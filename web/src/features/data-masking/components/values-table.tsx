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
import { ArrowRight, ShieldCheck } from 'lucide-react'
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
import {
  DATA_MASKING_LABEL_KEYS,
  type DataMaskingCategory,
} from '@/features/system-settings/request-policies/defaults'
import { toIntlLocale } from '@/i18n/languages'
import dayjs from '@/lib/dayjs'
import { formatNumber } from '@/lib/format'

import type { ActiveLogDrilldown, DataMaskingValueStat } from '../types'
import { ClientTablePager } from './client-table-pager'

const PAGE_SIZE = 50

interface ValuesTableProps {
  items: DataMaskingValueStat[]
  onOpenLogs: (drilldown: ActiveLogDrilldown) => void
}

export function ValuesTable(props: ValuesTableProps) {
  const { t, i18n } = useTranslation()
  const locale = toIntlLocale(i18n.resolvedLanguage || i18n.language)
  const [page, setPage] = useState(1)

  const firstKey = props.items[0]?.value_key ?? ''
  useEffect(() => {
    setPage(1)
  }, [props.items.length, firstKey])

  const resolveCategoryLabel = (category: string): string => {
    const key = DATA_MASKING_LABEL_KEYS[category as DataMaskingCategory]
    return key ? t(key) : category
  }

  if (props.items.length === 0) {
    return (
      <EmptyState
        icon={ShieldCheck}
        title={t('No matched sensitive values')}
        description={t(
          'No sensitive values matched the selected time range and filters.'
        )}
        className='min-h-[240px]'
      />
    )
  }

  const totalPages = Math.max(1, Math.ceil(props.items.length / PAGE_SIZE))
  const safePage = Math.min(page, totalPages)
  const pageItems = props.items.slice(
    (safePage - 1) * PAGE_SIZE,
    safePage * PAGE_SIZE
  )

  return (
    <div>
      <Table className='[&_td]:px-2 [&_th]:px-2'>
        <TableHeader>
          <TableRow>
            <TableHead>{t('Matched Value')}</TableHead>
            <TableHead>{t('Category')}</TableHead>
            <TableHead className='hidden md:table-cell'>
              {t('Placeholder')}
            </TableHead>
            <TableHead className='text-right'>{t('Occurrences')}</TableHead>
            <TableHead className='hidden lg:table-cell'>
              {t('Triggered Keys')}
            </TableHead>
            <TableHead className='hidden sm:table-cell'>
              {t('Last Seen')}
            </TableHead>
            <TableHead className='text-right'>{t('Matched Logs')}</TableHead>
          </TableRow>
        </TableHeader>
        <TableBody className='[&>tr]:h-12'>
          {pageItems.map((item) => {
            const primaryHits = item.replaced_hits + item.detected_hits
            const tokensPreview = (item.top_tokens ?? []).join(', ')

            return (
              <TableRow key={`${item.category}:${item.value_key}`}>
                <TableCell className='max-w-[215px] 2xl:max-w-[320px]'>
                  <div className='flex min-w-0 items-center gap-1'>
                    <code
                      data-table-text='secondary'
                      className='bg-muted/60 block max-w-[165px] truncate rounded px-1.5 py-0.5 !font-mono 2xl:max-w-[280px]'
                      title={item.preview}
                    >
                      {item.preview}
                    </code>
                    {item.preview && (
                      <CopyButton
                        value={item.preview}
                        className='size-6 shrink-0'
                        iconClassName='size-3'
                      />
                    )}
                  </div>
                </TableCell>

                <TableCell>
                  <StatusBadge
                    data-table-text='secondary'
                    label={resolveCategoryLabel(item.category)}
                    variant='blue'
                    size='sm'
                    copyable={false}
                    className='px-0'
                  />
                </TableCell>

                <TableCell className='hidden md:table-cell'>
                  {item.placeholder ? (
                    <code
                      data-table-text='secondary'
                      className='text-muted-foreground !font-mono'
                    >
                      {item.placeholder}
                    </code>
                  ) : (
                    <span
                      data-table-text='secondary'
                      className='text-muted-foreground'
                    >
                      -
                    </span>
                  )}
                </TableCell>

                <TableCell className='text-right tabular-nums'>
                  <div data-table-text='secondary' className='!font-medium'>
                    {formatNumber(primaryHits, locale)}
                  </div>
                  {item.skipped_code_hits > 0 && (
                    <div
                      data-table-text='secondary'
                      className='text-muted-foreground'
                    >
                      {t('Skipped {{count}}', {
                        count: formatNumber(item.skipped_code_hits, locale),
                      })}
                    </div>
                  )}
                </TableCell>

                <TableCell className='hidden max-w-[135px] lg:table-cell 2xl:max-w-[220px]'>
                  {tokensPreview ? (
                    <span
                      data-table-text='secondary'
                      className='text-muted-foreground block max-w-[115px] truncate 2xl:max-w-[200px]'
                      title={tokensPreview}
                    >
                      {tokensPreview}
                      {item.token_count > (item.top_tokens?.length ?? 0) &&
                        ` +${item.token_count - (item.top_tokens?.length ?? 0)}`}
                    </span>
                  ) : (
                    <span
                      data-table-text='secondary'
                      className='text-muted-foreground'
                    >
                      -
                    </span>
                  )}
                </TableCell>

                <TableCell
                  data-table-text='secondary'
                  className='text-muted-foreground hidden whitespace-nowrap tabular-nums sm:table-cell'
                >
                  {item.last_seen_at > 0
                    ? dayjs.unix(item.last_seen_at).format('MM-DD HH:mm')
                    : '-'}
                </TableCell>

                <TableCell className='text-right'>
                  <Button
                    type='button'
                    variant='outline'
                    size='sm'
                    data-table-text='secondary'
                    className='h-7 gap-1 px-2 tabular-nums'
                    onClick={() =>
                      props.onOpenLogs({
                        title: item.preview,
                        subtitle: resolveCategoryLabel(item.category),
                        category: item.category,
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
  )
}

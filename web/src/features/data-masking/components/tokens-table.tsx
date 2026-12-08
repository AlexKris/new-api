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
import { ArrowRight, Filter, Key } from 'lucide-react'
import { useEffect, useState } from 'react'
import { useTranslation } from 'react-i18next'

import { EmptyState } from '@/components/empty-state'
import { Badge } from '@/components/ui/badge'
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

import type { ActiveLogDrilldown, DataMaskingTokenStat } from '../types'
import { ClientTablePager } from './client-table-pager'

const PAGE_SIZE = 50

export interface TokenPrincipalFilter {
  tokenId: number
  tokenName: string
  username: string
  emptyToken: boolean
}

interface TokensTableProps {
  tokens: DataMaskingTokenStat[]
  onFilterToken: (principal: TokenPrincipalFilter) => void
  onOpenLogs: (drilldown: ActiveLogDrilldown) => void
}

export function TokensTable(props: TokensTableProps) {
  const { t, i18n } = useTranslation()
  const locale = toIntlLocale(i18n.resolvedLanguage || i18n.language)
  const [page, setPage] = useState(1)

  useEffect(() => {
    setPage(1)
  }, [props.tokens.length])

  const resolveCategoryLabel = (category: string): string => {
    const key = DATA_MASKING_LABEL_KEYS[category as DataMaskingCategory]
    return key ? t(key) : category
  }

  if (props.tokens.length === 0) {
    return (
      <EmptyState
        icon={Key}
        title={t('No token attributions')}
        description={t(
          'No API keys triggered sensitive data masking in the selected window.'
        )}
        className='min-h-[240px]'
      />
    )
  }

  const totalPages = Math.max(1, Math.ceil(props.tokens.length / PAGE_SIZE))
  const safePage = Math.min(page, totalPages)
  const pageTokens = props.tokens.slice(
    (safePage - 1) * PAGE_SIZE,
    safePage * PAGE_SIZE
  )

  return (
    <div>
      <div className='overflow-x-auto'>
        <Table>
          <TableHeader>
            <TableRow>
              <TableHead>{t('API Key / User')}</TableHead>
              <TableHead className='text-right'>
                {t('Unique Matched Values')}
              </TableHead>
              <TableHead className='text-right'>{t('Occurrences')}</TableHead>
              <TableHead className='hidden md:table-cell'>
                {t('Categories')}
              </TableHead>
              <TableHead className='hidden sm:table-cell'>
                {t('Last Seen')}
              </TableHead>
              <TableHead className='text-right'>{t('Actions')}</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {pageTokens.map((tok) => {
              const displayToken = tok.token_name || tok.username || '-'
              const isEmptyToken = tok.token_id === 0 && !tok.token_name
              const uniqueValues =
                tok.distinct_severe_values + tok.distinct_privacy_values
              return (
                <TableRow
                  key={`${tok.token_id}:${tok.token_name}:${tok.user_id}:${tok.username}`}
                >
                  <TableCell>
                    <div className='text-xs font-medium'>{displayToken}</div>
                    {tok.username && tok.token_name && (
                      <div className='text-muted-foreground text-[11px]'>
                        @{tok.username}
                      </div>
                    )}
                  </TableCell>

                  <TableCell className='text-right text-xs font-medium tabular-nums'>
                    {formatNumber(uniqueValues, locale)}
                  </TableCell>

                  <TableCell className='text-right text-xs tabular-nums'>
                    {formatNumber(tok.total_hits, locale)}
                  </TableCell>

                  <TableCell className='hidden max-w-[280px] whitespace-normal md:table-cell'>
                    <div className='flex flex-wrap items-center gap-1'>
                      {tok.categories.slice(0, 3).map((cat) => (
                        <Badge
                          key={cat}
                          variant='secondary'
                          data-table-text='secondary'
                          className='h-5 px-2'
                        >
                          {resolveCategoryLabel(cat)}
                        </Badge>
                      ))}
                      {tok.categories.length > 3 && (
                        <Badge
                          variant='outline'
                          data-table-text='secondary'
                          className='text-muted-foreground h-5 px-1.5 tabular-nums'
                        >
                          +{tok.categories.length - 3}
                        </Badge>
                      )}
                    </div>
                  </TableCell>

                  <TableCell className='text-muted-foreground hidden text-xs whitespace-nowrap tabular-nums sm:table-cell'>
                    {tok.last_seen_at > 0
                      ? dayjs.unix(tok.last_seen_at).format('MM-DD HH:mm')
                      : '-'}
                  </TableCell>

                  <TableCell className='text-right'>
                    <div className='inline-flex items-center justify-end gap-1.5'>
                      <Button
                        type='button'
                        variant='ghost'
                        size='sm'
                        className='h-7 gap-1 px-2 text-xs'
                        onClick={() =>
                          props.onFilterToken({
                            tokenId: tok.token_id,
                            tokenName: tok.token_name,
                            username: tok.username,
                            emptyToken: isEmptyToken,
                          })
                        }
                      >
                        <Filter className='size-3' aria-hidden='true' />
                        {t('Filter')}
                      </Button>
                      <Button
                        type='button'
                        variant='outline'
                        size='sm'
                        className='h-7 gap-1 px-2.5 text-xs tabular-nums'
                        onClick={() =>
                          props.onOpenLogs({
                            title: displayToken,
                            subtitle: tok.username
                              ? `@${tok.username}`
                              : t('API Key'),
                            tokenId:
                              tok.token_id > 0 ? tok.token_id : undefined,
                            tokenName: tok.token_name || undefined,
                            username: tok.username || undefined,
                            emptyToken: isEmptyToken,
                          })
                        }
                      >
                        {t('View {{count}} logs', {
                          count: formatNumber(tok.hit_log_count, locale),
                        })}
                        <ArrowRight className='size-3' aria-hidden='true' />
                      </Button>
                    </div>
                  </TableCell>
                </TableRow>
              )
            })}
          </TableBody>
        </Table>
      </div>
      <ClientTablePager
        page={safePage}
        pageSize={PAGE_SIZE}
        totalItems={props.tokens.length}
        onPageChange={setPage}
      />
    </div>
  )
}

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
import { Hash, Layers, RefreshCw, ShieldCheck } from 'lucide-react'
import { useRef, useState, type KeyboardEvent } from 'react'
import { useTranslation } from 'react-i18next'

import {
  Tooltip,
  TooltipContent,
  TooltipTrigger,
} from '@/components/ui/tooltip'
import { toIntlLocale } from '@/i18n/languages'
import dayjs from '@/lib/dayjs'
import { formatCompactNumber, formatNumber } from '@/lib/format'
import { cn } from '@/lib/utils'

import type {
  DataMaskingDashboardSummary,
  DataMaskingTrendPoint,
} from '../types'

interface OverviewStripProps {
  summary: DataMaskingDashboardSummary
  trend: DataMaskingTrendPoint[]
  granularity: 'hour' | 'day'
}

function formatRatePercent(numerator: number, denominator: number): string {
  if (denominator <= 0) {
    return '0.0%'
  }
  const pct = (numerator / denominator) * 100
  if (pct > 0 && pct < 0.1) {
    return '<0.1%'
  }
  return `${pct.toFixed(1)}%`
}

export function OverviewStrip(props: OverviewStripProps) {
  const { t, i18n } = useTranslation()
  const locale = toIntlLocale(i18n.resolvedLanguage || i18n.language)
  const summary = props.summary
  const [focusedTrendIndex, setFocusedTrendIndex] = useState(0)
  const barRefs = useRef<Array<HTMLButtonElement | null>>([])

  const hitRate = formatRatePercent(
    summary.hit_requests,
    summary.scanned_requests
  )
  const avgPerReplacedReq =
    summary.replaced_requests > 0
      ? (summary.total_replaced_hits / summary.replaced_requests).toFixed(1)
      : '0.0'
  const maxTrendHits = Math.max(1, ...props.trend.map((pt) => pt.hit_requests))
  const safeFocusIndex =
    props.trend.length > 0
      ? Math.min(focusedTrendIndex, props.trend.length - 1)
      : 0
  const firstPoint = props.trend[0]
  const lastPoint = props.trend.at(-1)
  const firstTrendAxis = firstPoint
    ? dayjs
        .unix(firstPoint.timestamp)
        .format(props.granularity === 'hour' ? 'HH:00' : 'MM-DD')
    : ''
  const lastTrendAxis = lastPoint
    ? dayjs
        .unix(lastPoint.timestamp)
        .format(props.granularity === 'hour' ? 'HH:00' : 'MM-DD')
    : ''

  const handleTrendKeyDown = (
    event: KeyboardEvent<HTMLButtonElement>,
    index: number
  ) => {
    if (props.trend.length === 0) {
      return
    }
    let nextIndex = index
    if (event.key === 'ArrowRight') {
      nextIndex = Math.min(props.trend.length - 1, index + 1)
    } else if (event.key === 'ArrowLeft') {
      nextIndex = Math.max(0, index - 1)
    } else if (event.key === 'Home') {
      nextIndex = 0
    } else if (event.key === 'End') {
      nextIndex = props.trend.length - 1
    } else {
      return
    }
    event.preventDefault()
    setFocusedTrendIndex(nextIndex)
    barRefs.current[nextIndex]?.focus()
  }

  return (
    <div className='grid grid-cols-1 gap-2.5 sm:grid-cols-2 xl:grid-cols-12'>
      <div className='bg-card flex flex-col justify-between rounded-lg border px-3.5 py-2.5 xl:col-span-3'>
        <div className='flex items-center justify-between gap-2'>
          <span className='text-muted-foreground truncate text-xs font-medium'>
            {t('Matched Requests')}
          </span>
          <ShieldCheck
            className='text-primary size-4 shrink-0'
            aria-hidden='true'
          />
        </div>
        <div className='mt-1.5 flex items-baseline gap-2'>
          <span className='text-xl font-semibold tabular-nums'>
            {formatNumber(summary.hit_requests, locale)}
          </span>
          <span className='text-muted-foreground truncate text-xs tabular-nums'>
            {t('{{rate}} of scanned', { rate: hitRate })}
          </span>
        </div>
        <p
          className='text-muted-foreground mt-1 truncate text-[11px]'
          title={t('Scanned {{scanned}} / Total {{total}}', {
            scanned: formatNumber(summary.scanned_requests, locale),
            total: formatNumber(summary.total_requests, locale),
          })}
        >
          {t('Scanned {{scanned}} / Total {{total}}', {
            scanned: formatCompactNumber(summary.scanned_requests, locale),
            total: formatCompactNumber(summary.total_requests, locale),
          })}
        </p>
      </div>

      <div className='bg-card flex flex-col justify-between rounded-lg border px-3.5 py-2.5 xl:col-span-2'>
        <div className='flex items-center justify-between gap-2'>
          <span className='text-muted-foreground truncate text-xs font-medium'>
            {t('Unique Matched Values')}
          </span>
          <Layers className='text-primary size-4 shrink-0' aria-hidden='true' />
        </div>
        <div className='mt-1.5 flex items-baseline gap-2'>
          <span className='text-xl font-semibold tabular-nums'>
            {formatNumber(summary.distinct_total_values, locale)}
          </span>
        </div>
        <p className='text-muted-foreground mt-1 truncate text-[11px]'>
          {t('Dictionary active {{hit}} / {{total}}', {
            hit: formatNumber(summary.dictionary_hit_count, locale),
            total: formatNumber(summary.dictionary_configured_count, locale),
          })}
        </p>
      </div>

      <div className='bg-card flex flex-col justify-between rounded-lg border px-3.5 py-2.5 xl:col-span-2'>
        <div className='flex items-center justify-between gap-2'>
          <span className='text-muted-foreground truncate text-xs font-medium'>
            {t('Total Replacements')}
          </span>
          <Hash className='text-primary size-4 shrink-0' aria-hidden='true' />
        </div>
        <div className='mt-1.5 flex items-baseline gap-2'>
          <span
            className='text-xl font-semibold tabular-nums'
            title={formatNumber(summary.total_replaced_hits, locale)}
          >
            {formatCompactNumber(summary.total_replaced_hits, locale)}
          </span>
        </div>
        <p className='text-muted-foreground mt-1 truncate text-[11px]'>
          {summary.total_detected_hits > 0
            ? t('+ {{count}} observe-only hits', {
                count: formatCompactNumber(summary.total_detected_hits, locale),
              })
            : t('Avg {{avg}} per matched request', {
                avg: avgPerReplacedReq,
              })}
        </p>
      </div>

      <div className='bg-card flex flex-col justify-between rounded-lg border px-3.5 py-2.5 xl:col-span-5'>
        <div className='flex items-center justify-between gap-2'>
          <span className='text-muted-foreground truncate text-xs font-medium'>
            {props.granularity === 'hour'
              ? t('Hourly Match Trend')
              : t('Daily Match Trend')}
          </span>
          {summary.backfill_in_progress && (
            <span className='text-muted-foreground inline-flex items-center gap-1 text-[11px]'>
              <RefreshCw className='size-3 animate-spin' aria-hidden='true' />
              {t('Syncing history…')}
            </span>
          )}
        </div>
        <div
          className='mt-1.5 flex h-8 items-end gap-1'
          role='group'
          aria-label={t('Sensitive match trend chart')}
        >
          {props.trend.map((pt, index) => {
            const totalHeight =
              pt.hit_requests > 0
                ? Math.max(
                    12,
                    Math.round((pt.hit_requests / maxTrendHits) * 100)
                  )
                : 6
            const timeText =
              props.granularity === 'hour'
                ? dayjs.unix(pt.timestamp).format('MM-DD HH:00')
                : dayjs.unix(pt.timestamp).format('YYYY-MM-DD')

            return (
              <Tooltip key={pt.timestamp}>
                <TooltipTrigger
                  render={
                    <button
                      ref={(el) => {
                        barRefs.current[index] = el
                      }}
                      type='button'
                      tabIndex={index === safeFocusIndex ? 0 : -1}
                      onFocus={() => setFocusedTrendIndex(index)}
                      onKeyDown={(e) => handleTrendKeyDown(e, index)}
                      aria-label={`${timeText}: ${pt.hit_requests}`}
                      className='focus-visible:ring-ring group relative flex h-full min-w-0 flex-1 items-end rounded-xs focus-visible:ring-1 focus-visible:outline-none'
                    />
                  }
                >
                  <span
                    className={cn(
                      'w-full rounded-t-xs transition-opacity group-hover:opacity-85',
                      pt.hit_requests > 0 ? 'bg-primary/75' : 'bg-muted/70'
                    )}
                    style={{ height: `${totalHeight}%` }}
                  />
                </TooltipTrigger>
                <TooltipContent className='space-y-0.5 text-xs'>
                  <div className='font-medium'>{timeText}</div>
                  <div>
                    {t('Matched: {{count}}', {
                      count: formatNumber(pt.hit_requests, locale),
                    })}
                  </div>
                  <div>
                    {t('Scanned: {{count}}', {
                      count: formatNumber(pt.scanned_requests, locale),
                    })}
                  </div>
                </TooltipContent>
              </Tooltip>
            )
          })}
        </div>
        {props.trend.length > 0 && (
          <div className='text-muted-foreground mt-1 flex items-center justify-between text-[11px] leading-none tabular-nums'>
            <span>{firstTrendAxis}</span>
            {props.trend.length > 1 && <span>{lastTrendAxis}</span>}
          </div>
        )}
      </div>
    </div>
  )
}

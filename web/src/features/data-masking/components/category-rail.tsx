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
import { Layers } from 'lucide-react'
import { useMemo, useRef, type KeyboardEvent } from 'react'
import { useTranslation } from 'react-i18next'

import {
  DATA_MASKING_LABEL_KEYS,
  type DataMaskingCategory,
} from '@/features/system-settings/request-policies/defaults'
import { toIntlLocale } from '@/i18n/languages'
import { formatCompactNumber, formatNumber } from '@/lib/format'
import { cn } from '@/lib/utils'

import type {
  DataMaskingCategoryStat,
  DataMaskingDashboardSummary,
} from '../types'

interface CategoryRailProps {
  categories: DataMaskingCategoryStat[]
  summary: DataMaskingDashboardSummary
  selectedCategory: string
  onSelectCategory: (category: string) => void
}

export function CategoryRail(props: CategoryRailProps) {
  const { t, i18n } = useTranslation()
  const locale = toIntlLocale(i18n.resolvedLanguage || i18n.language)
  const optionRefs = useRef<Array<HTMLButtonElement | null>>([])

  const optionKeys = useMemo(
    () => ['all', ...props.categories.map((cat) => cat.category)],
    [props.categories]
  )

  const maxLogCount = Math.max(
    1,
    ...props.categories.map((cat) => cat.log_count)
  )

  const resolveCategoryLabel = (category: string): string => {
    const key = DATA_MASKING_LABEL_KEYS[category as DataMaskingCategory]
    return key ? t(key) : category
  }

  const handleOptionKeyDown = (
    event: KeyboardEvent<HTMLButtonElement>,
    index: number
  ) => {
    let nextIndex = index
    if (event.key === 'ArrowDown' || event.key === 'ArrowRight') {
      nextIndex = (index + 1) % optionKeys.length
    } else if (event.key === 'ArrowUp' || event.key === 'ArrowLeft') {
      nextIndex = (index - 1 + optionKeys.length) % optionKeys.length
    } else if (event.key === 'Home') {
      nextIndex = 0
    } else if (event.key === 'End') {
      nextIndex = optionKeys.length - 1
    } else {
      return
    }
    event.preventDefault()
    const nextCategory = optionKeys[nextIndex]
    if (nextCategory) {
      props.onSelectCategory(nextCategory)
      optionRefs.current[nextIndex]?.focus()
    }
  }

  return (
    <aside
      aria-label={t('Masking categories')}
      className='bg-card flex flex-col rounded-lg border p-2'
    >
      <div className='flex items-center justify-between px-2 py-1.5'>
        <span className='text-muted-foreground text-xs font-semibold'>
          {t('Matched Categories')}
        </span>
        <span className='text-muted-foreground text-[11px]'>
          {t('Values · Logs')}
        </span>
      </div>

      <div
        role='listbox'
        aria-label={t('Matched Categories')}
        className='flex flex-row gap-1 overflow-x-auto pb-1 lg:flex-col lg:overflow-x-visible lg:pb-0'
      >
        <button
          ref={(el) => {
            optionRefs.current[0] = el
          }}
          type='button'
          role='option'
          tabIndex={props.selectedCategory === 'all' ? 0 : -1}
          aria-selected={props.selectedCategory === 'all'}
          onClick={() => props.onSelectCategory('all')}
          onKeyDown={(e) => handleOptionKeyDown(e, 0)}
          className={cn(
            'focus-visible:ring-ring flex shrink-0 flex-col gap-1 rounded-md px-2.5 py-2 text-left transition-colors focus-visible:ring-1 focus-visible:outline-none lg:w-full',
            props.selectedCategory === 'all'
              ? 'bg-accent text-accent-foreground font-medium'
              : 'hover:bg-muted/60 text-foreground'
          )}
        >
          <div className='flex items-center justify-between gap-3'>
            <span className='inline-flex items-center gap-1.5 text-xs'>
              <Layers
                className='text-muted-foreground size-3.5 shrink-0'
                aria-hidden='true'
              />
              <span className='whitespace-nowrap'>{t('All Categories')}</span>
            </span>
            <span className='text-muted-foreground text-xs whitespace-nowrap tabular-nums'>
              {formatNumber(props.summary.distinct_total_values, locale)} ·{' '}
              {formatCompactNumber(props.summary.hit_requests, locale)}
            </span>
          </div>
        </button>

        {props.categories.map((cat, idx) => {
          const optionIndex = idx + 1
          const isSelected = props.selectedCategory === cat.category
          const barWidth =
            cat.log_count > 0
              ? Math.max(6, Math.round((cat.log_count / maxLogCount) * 100))
              : 0
          const isZero = cat.log_count === 0 && cat.distinct_values === 0

          return (
            <button
              key={cat.category}
              ref={(el) => {
                optionRefs.current[optionIndex] = el
              }}
              type='button'
              role='option'
              tabIndex={isSelected ? 0 : -1}
              aria-selected={isSelected}
              onClick={() => props.onSelectCategory(cat.category)}
              onKeyDown={(e) => handleOptionKeyDown(e, optionIndex)}
              className={cn(
                'focus-visible:ring-ring flex shrink-0 flex-col gap-1 rounded-md px-2.5 py-1.5 text-left transition-colors focus-visible:ring-1 focus-visible:outline-none lg:w-full',
                isSelected
                  ? 'bg-accent text-accent-foreground font-medium'
                  : 'hover:bg-muted/60',
                isZero && !isSelected && 'opacity-60'
              )}
            >
              <div className='flex items-center justify-between gap-3'>
                <span className='inline-flex min-w-0 items-center gap-1.5 text-xs'>
                  <span
                    aria-hidden='true'
                    className='bg-primary size-1.5 shrink-0 rounded-full'
                  />
                  <span className='truncate'>
                    {resolveCategoryLabel(cat.category)}
                  </span>
                </span>
                <span className='text-muted-foreground shrink-0 text-xs tabular-nums'>
                  {formatNumber(cat.distinct_values, locale)} ·{' '}
                  {formatCompactNumber(cat.log_count, locale)}
                </span>
              </div>
              <div className='bg-muted h-1 w-full overflow-hidden rounded-full'>
                {barWidth > 0 && (
                  <div
                    className='bg-primary/75 h-full rounded-full transition-all'
                    style={{ width: `${barWidth}%` }}
                  />
                )}
              </div>
            </button>
          )
        })}
      </div>
    </aside>
  )
}

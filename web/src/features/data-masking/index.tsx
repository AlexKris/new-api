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
import { keepPreviousData, useQuery } from '@tanstack/react-query'
import { Link } from '@tanstack/react-router'
import { FileText, RefreshCw, RotateCcw, Search } from 'lucide-react'
import { useMemo, useState } from 'react'
import { useTranslation } from 'react-i18next'

import { ErrorState } from '@/components/error-state'
import { SectionPageLayout } from '@/components/layout/components/section-page-layout'
import { LoadingState } from '@/components/loading-state'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs'
import { CompactDateTimeRangePicker } from '@/features/usage-logs/components/compact-date-time-range-picker'
import { useDebounce } from '@/hooks'
import { toIntlLocale } from '@/i18n/languages'
import dayjs from '@/lib/dayjs'
import { formatNumber } from '@/lib/format'
import { ROLE } from '@/lib/roles'
import { cn } from '@/lib/utils'
import { useAuthStore } from '@/stores/auth-store'

import { getDataMaskingDashboard } from './api'
import { CategoryRail } from './components/category-rail'
import { DictionaryTable } from './components/dictionary-table'
import { MatchedLogsDrawer } from './components/matched-logs-drawer'
import { OverviewStrip } from './components/overview-strip'
import {
  TokensTable,
  type TokenPrincipalFilter,
} from './components/tokens-table'
import { ValuesTable } from './components/values-table'
import type {
  ActiveLogDrilldown,
  DataMaskingDashboardParams,
  DataMaskingTimePreset,
  DataMaskingViewTab,
} from './types'

const PRESET_DAYS: Record<
  Exclude<DataMaskingTimePreset, 'custom' | '24h'>,
  number
> = {
  '7d': 7,
  '14d': 14,
  '30d': 30,
}

function computePresetWindow(preset: Exclude<DataMaskingTimePreset, 'custom'>) {
  const now = dayjs()
  const end = now.unix()
  if (preset === '24h') {
    return {
      start: end - 24 * 3600,
      end,
    }
  }
  const days = PRESET_DAYS[preset]
  return {
    start: now
      .subtract(days - 1, 'day')
      .startOf('day')
      .unix(),
    end,
  }
}

export function DataMaskingDashboard() {
  const { t, i18n } = useTranslation()
  const locale = toIntlLocale(i18n.resolvedLanguage || i18n.language)
  const userRole = useAuthStore((s) => s.auth.user?.role ?? 0)
  const isRoot = userRole >= ROLE.SUPER_ADMIN

  const [preset, setPreset] = useState<DataMaskingTimePreset>('7d')
  const [timeWindow, setTimeWindow] = useState(() => computePresetWindow('7d'))
  const [tokenFilter, setTokenFilter] = useState('')
  const [usernameFilter, setUsernameFilter] = useState('')
  const [groupFilter, setGroupFilter] = useState('')
  const [pinnedPrincipal, setPinnedPrincipal] =
    useState<TokenPrincipalFilter | null>(null)
  const [selectedCategory, setSelectedCategory] = useState('all')
  const [activeTab, setActiveTab] = useState<DataMaskingViewTab>('values')
  const [searchQuery, setSearchQuery] = useState('')
  const [drilldown, setDrilldown] = useState<ActiveLogDrilldown | null>(null)

  const debouncedToken = useDebounce(tokenFilter.trim(), 350)
  const debouncedUsername = useDebounce(usernameFilter.trim(), 350)
  const debouncedGroup = useDebounce(groupFilter.trim(), 350)
  const debouncedSearch = useDebounce(searchQuery.trim(), 350)

  const tzOffset = useMemo(() => new Date().getTimezoneOffset(), [])

  const queryParams = useMemo<DataMaskingDashboardParams>(() => {
    const tokenId =
      pinnedPrincipal && pinnedPrincipal.tokenId > 0
        ? pinnedPrincipal.tokenId
        : undefined
    const emptyTok = pinnedPrincipal?.emptyToken ? 1 : undefined

    return {
      start_timestamp: timeWindow.start,
      end_timestamp: timeWindow.end,
      token_id: tokenId,
      token_name: debouncedToken || undefined,
      empty_token: emptyTok,
      username: debouncedUsername || undefined,
      group: debouncedGroup || undefined,
      keyword: debouncedSearch || undefined,
      tz_offset: tzOffset,
    }
  }, [
    debouncedGroup,
    debouncedSearch,
    debouncedToken,
    debouncedUsername,
    pinnedPrincipal,
    timeWindow.end,
    timeWindow.start,
    tzOffset,
  ])

  const dashboardQuery = useQuery({
    queryKey: ['data-masking-dashboard', queryParams],
    queryFn: () => getDataMaskingDashboard(queryParams),
    placeholderData: keepPreviousData,
  })

  const selectPreset = (next: Exclude<DataMaskingTimePreset, 'custom'>) => {
    setPreset(next)
    setTimeWindow(computePresetWindow(next))
  }

  const handleRefresh = () => {
    if (preset !== 'custom') {
      const nextWindow = computePresetWindow(preset)
      if (
        nextWindow.start !== timeWindow.start ||
        nextWindow.end !== timeWindow.end
      ) {
        setTimeWindow(nextWindow)
        return
      }
    }
    void dashboardQuery.refetch()
  }

  const hasActiveFilters = Boolean(
    tokenFilter.trim() ||
    usernameFilter.trim() ||
    groupFilter.trim() ||
    pinnedPrincipal ||
    searchQuery.trim()
  )

  const resetFilters = () => {
    setTokenFilter('')
    setUsernameFilter('')
    setGroupFilter('')
    setPinnedPrincipal(null)
    setSearchQuery('')
    setSelectedCategory('all')
    selectPreset('7d')
  }

  const normalizedKeyword = searchQuery.trim().toLowerCase()

  const filteredValues = useMemo(() => {
    const raw = dashboardQuery.data?.items ?? []
    return raw.filter((item) => {
      if (selectedCategory !== 'all' && item.category !== selectedCategory) {
        return false
      }
      if (!normalizedKeyword) {
        return true
      }
      return (
        item.preview.toLowerCase().includes(normalizedKeyword) ||
        (item.placeholder ?? '').toLowerCase().includes(normalizedKeyword) ||
        (item.top_tokens ?? []).some((tok) =>
          tok.toLowerCase().includes(normalizedKeyword)
        )
      )
    })
  }, [dashboardQuery.data?.items, normalizedKeyword, selectedCategory])

  const filteredDictionary = useMemo(() => {
    const raw = dashboardQuery.data?.dictionary_items ?? []
    if (!normalizedKeyword) {
      return raw
    }
    return raw.filter(
      (item) =>
        item.source.toLowerCase().includes(normalizedKeyword) ||
        item.placeholder.toLowerCase().includes(normalizedKeyword)
    )
  }, [dashboardQuery.data?.dictionary_items, normalizedKeyword])

  const filteredTokens = useMemo(() => {
    const raw = dashboardQuery.data?.tokens ?? []
    return raw.filter((tok) => {
      if (
        selectedCategory !== 'all' &&
        !tok.categories.includes(selectedCategory)
      ) {
        return false
      }
      if (!normalizedKeyword) {
        return true
      }
      return (
        tok.token_name.toLowerCase().includes(normalizedKeyword) ||
        tok.username.toLowerCase().includes(normalizedKeyword)
      )
    })
  }, [dashboardQuery.data?.tokens, normalizedKeyword, selectedCategory])

  return (
    <SectionPageLayout stackActionsOnMobile>
      <SectionPageLayout.Title>
        {t('Masking Dashboard')}
      </SectionPageLayout.Title>

      <SectionPageLayout.Actions>
        <Button
          variant='outline'
          size='sm'
          className='h-8 gap-1.5 text-xs'
          render={
            <Link
              to='/usage-logs/$section'
              params={{ section: 'common' }}
              search={{ dataMasking: 'hit' }}
            />
          }
        >
          <FileText className='size-3.5' aria-hidden='true' />
          {t('Hit Logs')}
        </Button>

        <Button
          type='button'
          variant='outline'
          size='icon-sm'
          className='size-8'
          disabled={dashboardQuery.isFetching}
          onClick={handleRefresh}
          aria-label={t('Refresh')}
        >
          <RefreshCw
            className={cn(
              'size-3.5',
              dashboardQuery.isFetching && 'animate-spin'
            )}
          />
        </Button>
      </SectionPageLayout.Actions>

      <SectionPageLayout.Content>
        <div className='flex flex-col gap-3'>
          {/* Compact Top Filter Bar */}
          <div className='bg-card flex flex-wrap items-center gap-2 rounded-lg border p-2.5'>
            <div
              role='group'
              aria-label={t('Time range presets')}
              className='bg-muted inline-flex shrink-0 items-center rounded-md p-0.5'
            >
              {(['24h', '7d', '14d', '30d'] as const).map((item) => (
                <button
                  key={item}
                  type='button'
                  aria-pressed={preset === item}
                  onClick={() => selectPreset(item)}
                  className={cn(
                    'rounded px-2.5 py-1 text-xs font-medium transition-colors',
                    preset === item
                      ? 'bg-background text-foreground shadow-xs'
                      : 'text-muted-foreground hover:text-foreground'
                  )}
                >
                  {item === '24h' && t('24h')}
                  {item === '7d' && t('7 Days')}
                  {item === '14d' && t('14 Days')}
                  {item === '30d' && t('30 Days')}
                </button>
              ))}
            </div>

            <CompactDateTimeRangePicker
              start={dayjs.unix(timeWindow.start).toDate()}
              end={dayjs.unix(timeWindow.end).toDate()}
              onChange={(range) => {
                if (range.start && range.end) {
                  setPreset('custom')
                  setTimeWindow({
                    start: dayjs(range.start).unix(),
                    end: dayjs(range.end).unix(),
                  })
                }
              }}
              className='h-8 w-full shrink-0 text-xs sm:w-auto'
            />

            <div
              className='bg-border hidden h-4 w-px shrink-0 xl:block'
              aria-hidden='true'
            />

            <Input
              value={tokenFilter}
              onChange={(e) => {
                setPinnedPrincipal(null)
                setTokenFilter(e.target.value)
              }}
              placeholder={t('Filter API Key name…')}
              aria-label={t('Filter API Key name…')}
              className='h-8 min-w-[130px] flex-1 text-xs sm:max-w-[180px]'
            />
            <Input
              value={usernameFilter}
              onChange={(e) => {
                setPinnedPrincipal(null)
                setUsernameFilter(e.target.value)
              }}
              placeholder={t('Filter username…')}
              aria-label={t('Filter username…')}
              className='h-8 min-w-[120px] flex-1 text-xs sm:max-w-[155px]'
            />
            <Input
              value={groupFilter}
              onChange={(e) => setGroupFilter(e.target.value)}
              placeholder={t('Filter group…')}
              aria-label={t('Filter group…')}
              className='h-8 min-w-[110px] flex-1 text-xs sm:max-w-[140px]'
            />

            {hasActiveFilters && (
              <Button
                type='button'
                variant='ghost'
                size='sm'
                className='h-8 gap-1 px-2.5 text-xs'
                onClick={resetFilters}
              >
                <RotateCcw className='size-3.5' aria-hidden='true' />
                {t('Reset')}
              </Button>
            )}
          </div>

          {dashboardQuery.isLoading && !dashboardQuery.data && (
            <LoadingState className='min-h-[360px]' />
          )}

          {dashboardQuery.isError && !dashboardQuery.data && (
            <ErrorState
              onRetry={() => {
                void dashboardQuery.refetch()
              }}
              className='min-h-[360px]'
            />
          )}

          {dashboardQuery.data && (
            <>
              {(dashboardQuery.data.summary.coverage_start_timestamp ?? 0) >
                timeWindow.start + 60 && (
                <div className='text-muted-foreground bg-muted/40 rounded-md border px-3 py-1.5 text-xs'>
                  {t('Indexed masking history starts from {{date}}.', {
                    date: dayjs
                      .unix(
                        dashboardQuery.data.summary.coverage_start_timestamp ??
                          0
                      )
                      .format('YYYY-MM-DD HH:mm'),
                  })}
                </div>
              )}

              <OverviewStrip
                summary={dashboardQuery.data.summary}
                trend={dashboardQuery.data.trend}
                granularity={dashboardQuery.data.granularity}
              />

              <div className='grid grid-cols-1 items-start gap-3 lg:grid-cols-[240px_minmax(0,1fr)]'>
                <div>
                  <CategoryRail
                    categories={dashboardQuery.data.categories}
                    summary={dashboardQuery.data.summary}
                    selectedCategory={selectedCategory}
                    onSelectCategory={setSelectedCategory}
                  />
                </div>

                <div className='bg-card min-w-0 rounded-lg border p-3'>
                  <Tabs
                    value={activeTab}
                    onValueChange={(val) =>
                      setActiveTab(val as DataMaskingViewTab)
                    }
                  >
                    <div className='mb-3 flex flex-wrap items-center justify-between gap-2'>
                      <TabsList>
                        <TabsTrigger value='values' className='text-xs'>
                          {t('Matched Values')} (
                          {formatNumber(filteredValues.length, locale)})
                        </TabsTrigger>
                        <TabsTrigger value='dictionary' className='text-xs'>
                          {t('Dictionary Watch')} (
                          {formatNumber(filteredDictionary.length, locale)})
                        </TabsTrigger>
                        <TabsTrigger value='tokens' className='text-xs'>
                          {t('By API Key')} (
                          {formatNumber(filteredTokens.length, locale)})
                        </TabsTrigger>
                      </TabsList>

                      <div className='flex flex-wrap items-center gap-2'>
                        {selectedCategory === 'dictionary' &&
                          activeTab === 'values' && (
                            <Button
                              type='button'
                              variant='secondary'
                              size='sm'
                              className='h-8 text-xs'
                              onClick={() => setActiveTab('dictionary')}
                            >
                              {t('Include 0-hit dictionary terms')}
                            </Button>
                          )}

                        <div className='relative w-full sm:w-56'>
                          <Search
                            className='text-muted-foreground pointer-events-none absolute top-1/2 left-2.5 size-3.5 -translate-y-1/2'
                            aria-hidden='true'
                          />
                          <Input
                            value={searchQuery}
                            onChange={(e) => setSearchQuery(e.target.value)}
                            placeholder={t('Search value, placeholder, key…')}
                            aria-label={t('Search value, placeholder, key…')}
                            className='h-8 pl-8 text-xs'
                          />
                        </div>
                      </div>
                    </div>

                    {dashboardQuery.data.summary.items_truncated &&
                      activeTab === 'values' && (
                        <p className='text-muted-foreground mb-2 text-xs'>
                          {t(
                            'Showing top 300 values per category; use search to locate specific entries.'
                          )}
                        </p>
                      )}

                    <TabsContent value='values'>
                      <ValuesTable
                        items={filteredValues}
                        onOpenLogs={setDrilldown}
                      />
                    </TabsContent>

                    <TabsContent value='dictionary'>
                      <DictionaryTable
                        items={filteredDictionary}
                        summary={dashboardQuery.data.summary}
                        isRoot={isRoot}
                        onOpenLogs={setDrilldown}
                      />
                    </TabsContent>

                    <TabsContent value='tokens'>
                      <TokensTable
                        tokens={filteredTokens}
                        onFilterToken={(principal) => {
                          setPinnedPrincipal(principal)
                          setTokenFilter(principal.tokenName)
                          setUsernameFilter(principal.username)
                          setActiveTab('values')
                        }}
                        onOpenLogs={setDrilldown}
                      />
                    </TabsContent>
                  </Tabs>
                </div>
              </div>
            </>
          )}
        </div>

        <MatchedLogsDrawer
          drilldown={drilldown}
          baseParams={queryParams}
          isRoot={isRoot}
          onClose={() => setDrilldown(null)}
        />
      </SectionPageLayout.Content>
    </SectionPageLayout>
  )
}

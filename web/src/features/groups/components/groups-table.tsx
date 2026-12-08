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
import { useMutation, useQueryClient } from '@tanstack/react-query'
import { Link, useNavigate, useSearch } from '@tanstack/react-router'
import type { ColumnDef, PaginationState } from '@tanstack/react-table'
import { Search, X } from 'lucide-react'
import { useMemo, useState, type ReactNode } from 'react'
import { useTranslation } from 'react-i18next'
import { toast } from 'sonner'

import {
  DISABLED_ROW_DESKTOP,
  DISABLED_ROW_MOBILE,
  DataTableColumnHeader,
  DataTablePage,
  StaticRowActions,
  useDataTable,
} from '@/components/data-table'
import { StatusBadge } from '@/components/status-badge'
import { Badge } from '@/components/ui/badge'
import {
  InputGroup,
  InputGroupAddon,
  InputGroupButton,
  InputGroupInput,
} from '@/components/ui/input-group'
import { Switch } from '@/components/ui/switch'
import { Tabs, TabsList, TabsTrigger } from '@/components/ui/tabs'
import {
  Tooltip,
  TooltipContent,
  TooltipTrigger,
} from '@/components/ui/tooltip'
import { useMediaQuery } from '@/hooks'
import { toIntlLocale } from '@/i18n/languages'
import { formatNumber } from '@/lib/format'
import { handleServerError } from '@/lib/handle-server-error'

import { invalidateAllGroupQueries, updateManageGroup } from '../api'
import {
  SERVICE_GROUP_STATUS,
  type ServiceGroupFilterTab,
  type ServiceGroupItem,
} from '../types'

type GroupsTableProps = {
  items: ServiceGroupItem[]
  isLoading?: boolean
  isFetching?: boolean
  onEdit: (item: ServiceGroupItem) => void
  onDelete: (item: ServiceGroupItem) => void
}

function ResourceCountPill(props: {
  label: string
  enabledCount: number
  totalCount: number
  extraHint?: string
  locale?: string
  tooltipText: string
  renderLink?: (children: ReactNode, className: string) => ReactNode
}) {
  const hasAny = props.totalCount > 0
  const hasInactive = props.totalCount > props.enabledCount
  const pillClassName = hasAny
    ? 'hover:bg-accent inline-flex items-center gap-1 rounded-md border px-2 py-0.5 transition-colors'
    : 'text-muted-foreground/70 inline-flex items-center gap-1 rounded-md border border-dashed px-2 py-0.5 opacity-70'

  const inner = (
    <>
      <span className='text-muted-foreground'>{props.label}</span>
      <span className='font-mono font-medium'>
        {formatNumber(props.enabledCount, props.locale)}
      </span>
      {hasInactive && (
        <span className='text-muted-foreground font-mono text-[11px]'>
          /{formatNumber(props.totalCount, props.locale)}
        </span>
      )}
      {props.extraHint && (
        <span className='text-muted-foreground font-mono text-[11px]'>
          {props.extraHint}
        </span>
      )}
    </>
  )

  if (!hasAny || !props.renderLink) {
    return <span className={pillClassName}>{inner}</span>
  }

  return (
    <Tooltip>
      <TooltipTrigger
        render={<span className='inline-flex' />}
      >
        {props.renderLink(inner, pillClassName)}
      </TooltipTrigger>
      <TooltipContent>
        <p>{props.tooltipText}</p>
      </TooltipContent>
    </Tooltip>
  )
}

export function GroupsTable(props: GroupsTableProps) {
  const { t, i18n } = useTranslation()
  const locale = toIntlLocale(i18n.resolvedLanguage || i18n.language)
  const queryClient = useQueryClient()
  const isMobile = useMediaQuery('(max-width: 640px)')

  const routeSearch = useSearch({ strict: false }) as {
    page?: number
    pageSize?: number
    filter?: string
    tab?: ServiceGroupFilterTab
  }
  const navigate = useNavigate()

  const [localKeyword, setLocalKeyword] = useState(routeSearch.filter ?? '')
  const [localTab, setLocalTab] = useState<ServiceGroupFilterTab>(
    routeSearch.tab ?? 'all'
  )
  const [pagination, setPagination] = useState<PaginationState>({
    pageIndex: Math.max(0, (routeSearch.page ?? 1) - 1),
    pageSize: routeSearch.pageSize ?? (isMobile ? 10 : 20),
  })

  const syncUrl = (next: {
    page?: number
    pageSize?: number
    filter?: string
    tab?: ServiceGroupFilterTab
  }) => {
    try {
      void navigate({
        to: '/groups',
        search: (prev: Record<string, unknown>) => ({
          ...prev,
          page: next.page && next.page > 1 ? next.page : undefined,
          pageSize: next.pageSize,
          filter: next.filter ? next.filter : undefined,
          tab: next.tab && next.tab !== 'all' ? next.tab : undefined,
        }),
        replace: true,
      })
    } catch {
      // Ignore router sync errors in isolated unit tests without full router context.
    }
  }

  const handleKeywordChange = (value: string) => {
    setLocalKeyword(value)
    setPagination((prev) => ({ ...prev, pageIndex: 0 }))
    syncUrl({
      page: 1,
      pageSize: pagination.pageSize,
      filter: value.trim(),
      tab: localTab,
    })
  }

  const handleTabChange = (value: ServiceGroupFilterTab) => {
    setLocalTab(value)
    setPagination((prev) => ({ ...prev, pageIndex: 0 }))
    syncUrl({
      page: 1,
      pageSize: pagination.pageSize,
      filter: localKeyword.trim(),
      tab: value,
    })
  }

  const toggleStatusMutation = useMutation({
    mutationFn: async (params: { item: ServiceGroupItem; enabled: boolean }) =>
      updateManageGroup(params.item.id, {
        name: params.item.name,
        description: params.item.description,
        status: params.enabled
          ? SERVICE_GROUP_STATUS.ENABLED
          : SERVICE_GROUP_STATUS.DISABLED,
        ratio: params.item.ratio,
        has_topup_ratio: params.item.has_topup_ratio,
        topup_ratio: params.item.topup_ratio,
        user_selectable: params.item.user_selectable,
        auto_order: params.item.auto_order,
        rate_limit_total: params.item.rate_limit_total,
        rate_limit_success: params.item.rate_limit_success,
        special_ratios: params.item.special_ratios,
        special_usable: params.item.special_usable,
      }),
    onSuccess: async (_res, vars) => {
      await invalidateAllGroupQueries(queryClient)
      toast.success(vars.enabled ? t('Group enabled') : t('Group disabled'))
    },
    onError: (error) => {
      handleServerError(error)
    },
  })

  const filteredItems = useMemo(() => {
    const q = localKeyword.trim().toLowerCase()
    return props.items.filter((item) => {
      if (
        localTab === 'enabled' &&
        item.status === SERVICE_GROUP_STATUS.DISABLED
      ) {
        return false
      }
      if (
        localTab === 'disabled' &&
        item.status !== SERVICE_GROUP_STATUS.DISABLED
      ) {
        return false
      }
      if (localTab === 'internal' && item.user_selectable) {
        return false
      }
      if (!q) return true
      if (item.name.toLowerCase().includes(q)) return true
      if (item.description.toLowerCase().includes(q)) return true
      return Boolean(
        item.aliases?.some((alias) => alias.toLowerCase().includes(q))
      )
    })
  }, [props.items, localKeyword, localTab])

  const columns = useMemo<ColumnDef<ServiceGroupItem>[]>(
    () => [
      {
        id: 'name',
        accessorKey: 'name',
        size: 240,
        minSize: 180,
        header: ({ column }) => (
          <DataTableColumnHeader column={column} title={t('Group')} />
        ),
        cell: ({ row }) => {
          const item = row.original
          return (
            <div className='space-y-1 py-0.5'>
              <div className='flex flex-wrap items-center gap-1.5'>
                <code className='bg-muted rounded px-1.5 py-0.5 font-mono text-xs font-medium'>
                  {item.name}
                </code>
                {item.auto_order > 0 && (
                  <Badge variant='secondary' className='text-[11px]'>
                    Auto #{formatNumber(item.auto_order, locale)}
                  </Badge>
                )}
              </div>
              {item.description && (
                <p className='text-muted-foreground text-xs'>
                  {item.description}
                </p>
              )}
              {item.aliases && item.aliases.length > 0 && (
                <p className='text-muted-foreground text-[11px]'>
                  {t('Formerly')}: {item.aliases.join(', ')}
                </p>
              )}
            </div>
          )
        },
      },
      {
        id: 'visibility',
        accessorKey: 'user_selectable',
        size: 130,
        minSize: 110,
        header: ({ column }) => (
          <DataTableColumnHeader column={column} title={t('Visibility')} />
        ),
        cell: ({ row }) => {
          const item = row.original
          return (
            <StatusBadge
              label={
                item.user_selectable ? t('User selectable') : t('Internal only')
              }
              variant={item.user_selectable ? 'green' : 'neutral'}
              size='sm'
              copyable={false}
            />
          )
        },
      },
      {
        id: 'ratio',
        accessorKey: 'ratio',
        size: 140,
        minSize: 110,
        header: ({ column }) => (
          <DataTableColumnHeader column={column} title={t('Ratio')} />
        ),
        cell: ({ row }) => {
          const item = row.original
          return (
            <div className='space-y-0.5 text-xs'>
              <div className='font-mono font-medium'>
                {formatNumber(item.ratio, locale)}x
              </div>
              {item.has_topup_ratio && (
                <div className='text-muted-foreground'>
                  {t('Top-up')}: {formatNumber(item.topup_ratio, locale)}x
                </div>
              )}
              {item.rate_limit_success > 0 && (
                <div className='text-muted-foreground'>
                  {t('Rate limit')}:{' '}
                  {formatNumber(item.rate_limit_total, locale)}/
                  {formatNumber(item.rate_limit_success, locale)}
                </div>
              )}
            </div>
          )
        },
      },
      {
        id: 'references',
        accessorFn: (item) => item.enabled_channel_count,
        size: 310,
        minSize: 250,
        header: ({ column }) => (
          <DataTableColumnHeader
            column={column}
            title={t('Linked resources (enabled / total)')}
          />
        ),
        cell: ({ row }) => {
          const item = row.original
          const directTokens = item.direct_token_count ?? item.token_count
          const enabledTokens = item.enabled_token_count ?? directTokens
          const autoTokens = item.auto_token_count ?? 0
          const enabledChannels = item.enabled_channel_count ?? item.channel_count
          const enabledUsers = item.enabled_user_count ?? item.user_count

          const keyStatusParam: ('1' | '2' | '3' | '4')[] =
            enabledTokens > 0 ? ['1'] : ['1', '2', '3', '4']
          const channelStatusParam =
            enabledChannels > 0 ? ['enabled'] : ['disabled']
          const userStatusParam: ('1' | '2')[] =
            enabledUsers > 0 ? ['1'] : ['1', '2']

          return (
            <div className='flex flex-wrap items-center gap-1.5 text-xs'>
              <ResourceCountPill
                label={t('API Keys')}
                enabledCount={enabledTokens}
                totalCount={directTokens}
                extraHint={
                  autoTokens > 0
                    ? `(+${formatNumber(autoTokens, locale)} Auto)`
                    : undefined
                }
                locale={locale}
                tooltipText={t(
                  'Enabled: {{enabled}} / Total: {{total}}',
                  {
                    enabled: formatNumber(enabledTokens, locale),
                    total: formatNumber(directTokens, locale),
                  }
                )}
                renderLink={
                  directTokens > 0
                    ? (children, className) => (
                        <Link
                          to='/keys'
                          search={{
                            group: [item.name],
                            status: keyStatusParam,
                          }}
                          className={className}
                        >
                          {children}
                        </Link>
                      )
                    : undefined
                }
              />

              <ResourceCountPill
                label={t('Channels')}
                enabledCount={enabledChannels}
                totalCount={item.channel_count}
                locale={locale}
                tooltipText={t(
                  'Enabled: {{enabled}} / Total: {{total}}',
                  {
                    enabled: formatNumber(enabledChannels, locale),
                    total: formatNumber(item.channel_count, locale),
                  }
                )}
                renderLink={
                  item.channel_count > 0
                    ? (children, className) => (
                        <Link
                          to='/channels'
                          search={{
                            group: [item.name],
                            status: channelStatusParam,
                          }}
                          className={className}
                        >
                          {children}
                        </Link>
                      )
                    : undefined
                }
              />

              <ResourceCountPill
                label={t('Users')}
                enabledCount={enabledUsers}
                totalCount={item.user_count}
                locale={locale}
                tooltipText={t(
                  'Enabled: {{enabled}} / Total: {{total}}',
                  {
                    enabled: formatNumber(enabledUsers, locale),
                    total: formatNumber(item.user_count, locale),
                  }
                )}
                renderLink={
                  item.user_count > 0
                    ? (children, className) => (
                        <Link
                          to='/users'
                          search={{
                            group: [item.name],
                            status: userStatusParam,
                          }}
                          className={className}
                        >
                          {children}
                        </Link>
                      )
                    : undefined
                }
              />

              {item.manager_count > 0 && (
                <span className='bg-muted/50 inline-flex items-center gap-1 rounded-md border px-2 py-0.5'>
                  <span className='text-muted-foreground'>
                    {t('Group managers')}
                  </span>
                  <span className='font-mono font-medium'>
                    {formatNumber(item.manager_count, locale)}
                  </span>
                </span>
              )}
            </div>
          )
        },
      },
      {
        id: 'status',
        accessorKey: 'status',
        size: 90,
        minSize: 80,
        header: t('Enabled'),
        enableSorting: false,
        cell: ({ row }) => {
          const item = row.original
          const isEnabled = item.status !== SERVICE_GROUP_STATUS.DISABLED
          return (
            <Switch
              size='sm'
              checked={isEnabled}
              disabled={toggleStatusMutation.isPending}
              aria-label={t('Toggle group {{name}}', { name: item.name })}
              onCheckedChange={(checked) =>
                toggleStatusMutation.mutate({ item, enabled: checked })
              }
            />
          )
        },
      },
      {
        id: 'actions',
        size: 80,
        minSize: 72,
        header: '',
        enableSorting: false,
        cell: ({ row }) => {
          const item = row.original
          const isDefault = item.name.toLowerCase() === 'default'
          return (
            <StaticRowActions
              editLabel={t('Edit group {{name}}', { name: item.name })}
              deleteLabel={t('Delete')}
              menuLabel={t('More actions for {{name}}', { name: item.name })}
              deleteDisabled={isDefault}
              onEdit={() => props.onEdit(item)}
              onDelete={() => props.onDelete(item)}
            />
          )
        },
      },
    ],
    [t, locale, toggleStatusMutation, props]
  )

  const { table } = useDataTable({
    data: filteredItems,
    columns,
    pagination,
    onPaginationChange: (updater) => {
      setPagination((prev) => {
        const next = typeof updater === 'function' ? updater(prev) : updater
        syncUrl({
          page: next.pageIndex + 1,
          pageSize: next.pageSize,
          filter: localKeyword.trim(),
          tab: localTab,
        })
        return next
      })
    },
    withFilteredRowModel: false,
    withFacetedRowModel: false,
    withPaginationRowModel: true,
    withSortedRowModel: true,
  })

  const toolbar = (
    <div className='flex flex-wrap items-center justify-between gap-2'>
      <InputGroup className='w-full sm:max-w-xs'>
        <InputGroupAddon>
          <Search className='size-4' aria-hidden='true' />
        </InputGroupAddon>
        <InputGroupInput
          value={localKeyword}
          onChange={(e) => handleKeywordChange(e.target.value)}
          placeholder={t('Search group identifier or description...')}
          aria-label={t('Search group identifier or description...')}
        />
        {localKeyword && (
          <InputGroupAddon align='inline-end'>
            <InputGroupButton
              type='button'
              size='icon-xs'
              aria-label={t('Clear search')}
              onClick={() => handleKeywordChange('')}
            >
              <X className='size-3.5' aria-hidden='true' />
            </InputGroupButton>
          </InputGroupAddon>
        )}
      </InputGroup>

      <Tabs
        value={localTab}
        onValueChange={(val) => handleTabChange(val as ServiceGroupFilterTab)}
      >
        <TabsList>
          <TabsTrigger value='all'>{t('All')}</TabsTrigger>
          <TabsTrigger value='enabled'>{t('Enabled')}</TabsTrigger>
          <TabsTrigger value='disabled'>{t('Disabled')}</TabsTrigger>
          <TabsTrigger value='internal'>{t('Internal only')}</TabsTrigger>
        </TabsList>
      </Tabs>
    </div>
  )

  return (
    <DataTablePage
      table={table}
      columns={columns}
      isLoading={props.isLoading}
      isFetching={props.isFetching}
      toolbar={toolbar}
      emptyTitle={t('No matching groups')}
      emptyDescription={t('Try adjusting your search or filter criteria.')}
      skeletonKeyPrefix='groups-skeleton'
      applyHeaderSize
      getRowClassName={(row, { isMobile: mobile }) => {
        if (row.original.status !== SERVICE_GROUP_STATUS.DISABLED) {
          return undefined
        }
        return mobile ? DISABLED_ROW_MOBILE : DISABLED_ROW_DESKTOP
      }}
    />
  )
}

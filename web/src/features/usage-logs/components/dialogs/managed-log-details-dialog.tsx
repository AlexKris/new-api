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
import { KeyRound } from 'lucide-react'
import type { ReactNode } from 'react'
import { useTranslation } from 'react-i18next'

import { Dialog } from '@/components/dialog'
import { ManagedGroupBadge } from '@/components/managed-group-badge'
import { StatusBadge, type StatusBadgeProps } from '@/components/status-badge'
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs'
import { formatNumber, formatTimestampToDate } from '@/lib/format'

import { getLogTypeConfig } from '../../lib/utils'
import type { ManagedGroupLogItem } from '../../types'
import { LogCostDisplay } from '../log-cost-display'
import { ModelBadge } from '../model-badge'
import { StreamTpsCell, TimingMetricsCell } from '../timing-metrics-cell'

interface ManagedLogDetailsDialogProps {
  log: ManagedGroupLogItem | null
  open: boolean
  groupDescription: string
  onOpenChange: (open: boolean) => void
}

function DetailRow(props: { label: string; value: ReactNode; mono?: boolean }) {
  return (
    <div className='flex min-w-0 items-start justify-between gap-4 py-1 text-xs'>
      <span className='text-muted-foreground shrink-0'>{props.label}</span>
      <span
        className={
          props.mono
            ? 'min-w-0 text-right font-mono break-all'
            : 'min-w-0 text-right break-all'
        }
      >
        {props.value}
      </span>
    </div>
  )
}

function DetailSection(props: { label: string; children: ReactNode }) {
  return (
    <section className='space-y-1 rounded-lg border p-3'>
      <h3 className='text-sm font-medium'>{props.label}</h3>
      {props.children}
    </section>
  )
}

export function ManagedLogDetailsDialog(props: ManagedLogDetailsDialogProps) {
  const { t } = useTranslation()
  const log = props.log
  if (!log) return null
  const typeConfig = getLogTypeConfig(log.type)

  return (
    <Dialog
      open={props.open}
      onOpenChange={props.onOpenChange}
      title={
        <>
          {t('Log Details')}
          <StatusBadge
            label={t(typeConfig.label)}
            variant={typeConfig.color as StatusBadgeProps['variant']}
            size='sm'
            copyable={false}
          />
        </>
      }
      description={t(
        'This view contains usage metadata only. Full request and response content is not available.'
      )}
      contentClassName='min-w-0 overflow-hidden sm:max-w-xl'
      titleClassName='flex items-center gap-2 text-base'
      descriptionClassName='sr-only'
      contentHeight='min(72dvh, 620px)'
      bodyClassName='pr-2 sm:pr-4'
    >
      <Tabs value='overview' className='w-full min-w-0 gap-3'>
        <TabsList variant='line' className='w-full justify-start border-b'>
          <TabsTrigger value='overview' className='flex-none px-3'>
            {t('Overview')}
          </TabsTrigger>
        </TabsList>
        <TabsContent value='overview'>
          <div className='w-full min-w-0 space-y-3 overflow-x-hidden py-1'>
            <DetailSection label={t('Overview')}>
              {log.request_id && (
                <DetailRow
                  label={t('Request ID')}
                  value={log.request_id}
                  mono
                />
              )}
              <DetailRow
                label={t('Time')}
                value={formatTimestampToDate(log.created_at)}
                mono
              />
              <DetailRow
                label={t('API Key')}
                value={
                  <StatusBadge
                    label={log.token_name}
                    icon={KeyRound}
                    size='sm'
                    showDot={false}
                    copyable={false}
                    className='border-border/60 bg-muted/30 text-foreground h-6 max-w-[220px] rounded-md border px-2 [font-family:var(--font-body)]'
                  />
                }
              />
              <DetailRow
                label={t('Model')}
                value={
                  log.model_name ? (
                    <ModelBadge modelName={log.model_name} />
                  ) : (
                    <StatusBadge
                      label={t('Unknown model')}
                      variant='neutral'
                      size='sm'
                      copyable={false}
                    />
                  )
                }
              />
              <DetailRow
                label={t('Group')}
                value={
                  <ManagedGroupBadge
                    group={log.use_group}
                    description={props.groupDescription}
                  />
                }
              />
              <DetailRow
                label={t('Stream')}
                value={
                  <StreamTpsCell
                    isStream={log.is_stream}
                    tokensPerSecond={
                      log.use_time > 0 && log.completion_tokens > 0
                        ? log.completion_tokens / log.use_time
                        : null
                    }
                  />
                }
              />
              <DetailRow
                label={t('Timing')}
                value={
                  <TimingMetricsCell
                    useTimeSec={log.use_time}
                    completionTokens={log.completion_tokens}
                    isStream={log.is_stream}
                    indicator='dot'
                  />
                }
              />
            </DetailSection>

            <DetailSection label={t('Tokens')}>
              <DetailRow
                label={t('Input Tokens')}
                value={formatNumber(log.prompt_tokens)}
              />
              <DetailRow
                label={t('Output Tokens')}
                value={formatNumber(log.completion_tokens)}
              />
              {(log.cache_tokens ?? 0) > 0 && (
                <DetailRow
                  label={t('Cache Read')}
                  value={formatNumber(log.cache_tokens ?? 0)}
                />
              )}
              {(log.cache_creation_tokens ?? 0) > 0 && (
                <DetailRow
                  label={t('Cache Creation')}
                  value={formatNumber(log.cache_creation_tokens ?? 0)}
                />
              )}
              <DetailRow
                label={t('Cost')}
                value={<LogCostDisplay quota={log.quota} other={null} />}
              />
            </DetailSection>

            {log.type === 5 && (
              <DetailSection label={t('Error details')}>
                <DetailRow
                  label={t('HTTP Status')}
                  value={log.status_code || t('Unknown')}
                />
                <DetailRow
                  label={t('Error Type')}
                  value={log.error_type || t('Unknown')}
                  mono
                />
                <DetailRow
                  label={t('Error Code')}
                  value={log.error_code || t('Unknown error code')}
                  mono
                />
              </DetailSection>
            )}

            <p className='text-muted-foreground text-xs'>
              {t(
                'This view contains usage metadata only. Full request and response content is not available.'
              )}
            </p>
          </div>
        </TabsContent>
      </Tabs>
    </Dialog>
  )
}

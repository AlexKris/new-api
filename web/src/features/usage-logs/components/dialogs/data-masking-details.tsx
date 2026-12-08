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
import { Eye, EyeOff } from 'lucide-react'
import { useTranslation } from 'react-i18next'

import { CopyButton } from '@/components/copy-button'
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
import { formatDisplayValue } from '@/features/data-masking/lib/mask-preview'
import {
  DATA_MASKING_LABEL_KEYS,
  type DataMaskingCategory,
} from '@/features/system-settings/request-policies/defaults'
import { toIntlLocale } from '@/i18n/languages'
import { formatNumber } from '@/lib/format'
import { cn } from '@/lib/utils'

import type { DataMaskingMatchItem, DataMaskingReport } from '../../types'
import { DetailRow, DetailSection } from './log-detail-layout'

function resolveActionBadge(
  action: DataMaskingMatchItem['action'],
  t: (key: string) => string
) {
  if (action === 'replaced') {
    return { label: t('Replaced'), variant: 'green' as const }
  }
  if (action === 'skipped_code') {
    return { label: t('Skipped (code/path)'), variant: 'neutral' as const }
  }
  return { label: t('Detect only'), variant: 'orange' as const }
}

function renderOutboundVerification(
  report: DataMaskingReport,
  t: (key: string, opts?: Record<string, unknown>) => string,
  locale: string | undefined
) {
  if (!report.outbound_sha256) return null
  const shortHash = `sha256:${report.outbound_sha256.slice(0, 12)}`
  const badgeLabel = report.outbound_verified
    ? t('Zero plaintext verified')
    : t('Residual in skipped context ({{count}})', {
        count: formatNumber(report.outbound_residual ?? 0, locale),
      })
  return (
    <DetailRow
      label={t('Outbound verification')}
      value={
        <span className='inline-flex flex-wrap items-center justify-end gap-1.5'>
          <StatusBadge
            label={badgeLabel}
            variant={report.outbound_verified ? 'green' : 'orange'}
            size='sm'
            copyable={false}
          />
          <code className='bg-muted rounded px-1.5 py-0.5 font-mono text-[11px]'>
            {shortHash}
          </code>
          <CopyButton
            value={report.outbound_sha256}
            className='size-5'
            iconClassName='size-3'
          />
        </span>
      }
    />
  )
}

export function DataMaskingDetails(props: {
  report: DataMaskingReport
  onViewDetails?: () => void
}) {
  const { t, i18n } = useTranslation()
  const locale = toIntlLocale(i18n.resolvedLanguage || i18n.language)
  const hits = Object.entries(props.report.hits ?? {}).filter(
    ([, count]) => count > 0
  )
  const errors = Object.entries(props.report.errors ?? {}).filter(
    ([, count]) => count > 0
  )
  const categoryLabel = (key: string) =>
    t(DATA_MASKING_LABEL_KEYS[key as DataMaskingCategory] ?? key)
  const isReplaceMode = props.report.mode === 'replace'

  return (
    <DetailSection label={t('Data masking')}>
      <DetailRow
        label={t('Mode')}
        value={isReplaceMode ? t('Replace matched values') : t('Detect only')}
      />
      {(isReplaceMode || (props.report.replaced ?? 0) > 0) && (
        <DetailRow
          label={t('Replaced values')}
          value={formatNumber(props.report.replaced ?? 0, locale)}
        />
      )}
      {renderOutboundVerification(props.report, t, locale)}
      {hits.length === 0 && (
        <p className='text-xs'>{t('No matches in inspected text')}</p>
      )}
      {hits.map(([key, count]) => (
        <DetailRow
          key={key}
          label={categoryLabel(key)}
          value={formatNumber(count, locale)}
        />
      ))}
      <DetailRow
        label={t('Detection time')}
        value={t('{{duration}} ms', {
          duration: formatNumber(props.report.elapsed_ms, locale),
        })}
      />
      {props.report.truncated && (
        <p className='text-xs'>{t('Detection truncated at the scan limit')}</p>
      )}
      {props.report.partial && (
        <p className='text-xs'>{t('Some content could not be inspected')}</p>
      )}
      {errors.length > 0 && (
        <DetailRow
          label={t('Detection errors')}
          value={errors
            .map(
              ([key, count]) =>
                `${categoryLabel(key)}: ${formatNumber(count, locale)}`
            )
            .join(', ')}
        />
      )}
      {hits.length > 0 && props.onViewDetails && (
        <div className='pt-1'>
          <Button
            type='button'
            variant='outline'
            size='sm'
            className='h-7 px-2.5 text-xs'
            onClick={props.onViewDetails}
          >
            {t('View matched items')}
          </Button>
        </div>
      )}
    </DetailSection>
  )
}

export function DataMaskingTabView(props: {
  report: DataMaskingReport
  sensitiveVisible?: boolean
  onSensitiveVisibleChange?: (next: boolean) => void
}) {
  const { t, i18n } = useTranslation()
  const locale = toIntlLocale(i18n.resolvedLanguage || i18n.language)
  const isSensitiveVisible = props.sensitiveVisible ?? true
  const hits = Object.entries(props.report.hits ?? {}).filter(
    ([, count]) => count > 0
  )
  const errors = Object.entries(props.report.errors ?? {}).filter(
    ([, count]) => count > 0
  )
  const totalHits = hits.reduce((sum, [, count]) => sum + count, 0)
  const items = props.report.items ?? []
  const isReplaceMode = props.report.mode === 'replace'
  const categoryLabel = (key: string) =>
    t(DATA_MASKING_LABEL_KEYS[key as DataMaskingCategory] ?? key)

  let content = (
    <p className='text-muted-foreground py-6 text-center text-sm'>
      {t('No matches in inspected text')}
    </p>
  )
  if (items.length > 0) {
    content = (
      <div className='space-y-2'>
        {props.onSensitiveVisibleChange && (
          <div className='flex items-center justify-end'>
            <Button
              type='button'
              variant={isSensitiveVisible ? 'secondary' : 'outline'}
              size='sm'
              onClick={() =>
                props.onSensitiveVisibleChange?.(!isSensitiveVisible)
              }
              aria-pressed={isSensitiveVisible}
              aria-label={
                isSensitiveVisible
                  ? t('Mask sensitive values')
                  : t('Reveal raw sensitive values')
              }
              className='h-7 gap-1.5 px-2.5 text-xs'
            >
              {isSensitiveVisible ? (
                <Eye className='size-3.5' aria-hidden='true' />
              ) : (
                <EyeOff className='size-3.5' aria-hidden='true' />
              )}
              <span>{isSensitiveVisible ? t('Plaintext') : t('Masked')}</span>
            </Button>
          </div>
        )}
        <div className='overflow-hidden rounded-md border'>
          <Table>
            <TableHeader>
              <TableRow className='h-9'>
                <TableHead className='h-9 text-xs'>{t('Category')}</TableHead>
                <TableHead className='h-9 text-xs'>
                  {t('Matched value')}
                </TableHead>
                <TableHead className='h-9 text-xs'>{t('Action')}</TableHead>
                <TableHead className='h-9 text-xs'>
                  {t('Placeholder')}
                </TableHead>
                <TableHead className='h-9 text-right text-xs'>
                  {t('Count')}
                </TableHead>
              </TableRow>
            </TableHeader>
            <TableBody className='[&>tr]:h-auto'>
              {items.map((item) => {
                const badge = resolveActionBadge(item.action, t)
                const displayPreview = formatDisplayValue(
                  item.preview,
                  item.category,
                  isSensitiveVisible
                )
                const canCopyPreview =
                  isSensitiveVisible || item.category === 'dictionary'
                return (
                  <TableRow
                    key={`${item.category}-${item.action}-${item.preview}-${item.placeholder ?? ''}`}
                  >
                    <TableCell className='py-2 text-xs'>
                      {categoryLabel(item.category)}
                    </TableCell>
                    <TableCell className='max-w-96 py-2 whitespace-normal'>
                      <div className='inline-flex max-w-full items-center gap-1'>
                        <code className='bg-muted rounded px-1.5 py-0.5 font-mono text-xs break-all'>
                          {displayPreview}
                        </code>
                        {canCopyPreview && item.preview && (
                          <CopyButton
                            value={item.preview}
                            className='size-6 shrink-0'
                            iconClassName='size-3'
                          />
                        )}
                      </div>
                    </TableCell>
                    <TableCell className='py-2'>
                      <StatusBadge
                        label={badge.label}
                        variant={badge.variant}
                        size='sm'
                        copyable={false}
                      />
                    </TableCell>
                    <TableCell className='py-2'>
                      {item.placeholder ? (
                        <div className='inline-flex items-center gap-1'>
                          {item.action !== 'replaced' && (
                            <span className='text-muted-foreground text-xs'>
                              {t('Preview:')}
                            </span>
                          )}
                          <code
                            className={cn(
                              'rounded px-1.5 py-0.5 font-mono text-xs',
                              item.action === 'replaced'
                                ? 'bg-muted/60'
                                : 'bg-muted/40 text-muted-foreground'
                            )}
                          >
                            {item.placeholder}
                          </code>
                          <CopyButton
                            value={item.placeholder}
                            className='size-6'
                            iconClassName='size-3'
                          />
                        </div>
                      ) : (
                        <span className='text-muted-foreground text-xs'>—</span>
                      )}
                    </TableCell>
                    <TableCell className='py-2 text-right font-mono text-xs tabular-nums'>
                      {formatNumber(item.count, locale)}
                    </TableCell>
                  </TableRow>
                )
              })}
            </TableBody>
          </Table>
        </div>
        {props.report.items_truncated && (
          <p className='text-xs text-amber-600 dark:text-amber-400'>
            {t('Showing the first 50 unique matched items.')}
          </p>
        )}
      </div>
    )
  } else if (hits.length > 0) {
    content = (
      <DetailSection label={t('Matched categories')}>
        {hits.map(([key, count]) => (
          <DetailRow
            key={key}
            label={categoryLabel(key)}
            value={formatNumber(count, locale)}
          />
        ))}
        <p className='text-muted-foreground pt-1 text-xs'>
          {t(
            'This historical record stored category counts only. New requests record specific matched values.'
          )}
        </p>
      </DetailSection>
    )
  }

  return (
    <div className='w-full min-w-0 space-y-3 py-1'>
      <DetailSection label={t('Inspection summary')}>
        <DetailRow
          label={t('Mode')}
          value={isReplaceMode ? t('Replace matched values') : t('Detect only')}
        />
        <DetailRow
          label={t('Matched hits')}
          value={formatNumber(totalHits, locale)}
        />
        {(isReplaceMode || (props.report.replaced ?? 0) > 0) && (
          <DetailRow
            label={t('Replaced values')}
            value={formatNumber(props.report.replaced ?? 0, locale)}
          />
        )}
        {renderOutboundVerification(props.report, t, locale)}
        <DetailRow
          label={t('Detection time')}
          value={t('{{duration}} ms', {
            duration: formatNumber(props.report.elapsed_ms, locale),
          })}
        />
        {props.report.truncated && (
          <p className='text-xs'>
            {t('Detection truncated at the scan limit')}
          </p>
        )}
        {props.report.partial && (
          <p className='text-xs'>{t('Some content could not be inspected')}</p>
        )}
        {errors.length > 0 && (
          <DetailRow
            label={t('Detection errors')}
            value={errors
              .map(
                ([key, count]) =>
                  `${categoryLabel(key)}: ${formatNumber(count, locale)}`
              )
              .join(', ')}
          />
        )}
      </DetailSection>
      {content}
    </div>
  )
}

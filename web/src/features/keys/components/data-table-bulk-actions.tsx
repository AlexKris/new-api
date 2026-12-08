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
import type { Table } from '@tanstack/react-table'
import {
  Copy,
  Trash2,
  Loader2,
  Shield,
  ShieldCheck,
  ShieldOff,
} from 'lucide-react'
import { useState, useCallback } from 'react'
import { useTranslation } from 'react-i18next'
import { toast } from 'sonner'

import { DataTableBulkActions as BulkActionsToolbar } from '@/components/data-table'
import { Button } from '@/components/ui/button'
import {
  Tooltip,
  TooltipContent,
  TooltipTrigger,
} from '@/components/ui/tooltip'
import { copyToClipboard } from '@/lib/copy-to-clipboard'
import { handleServerError } from '@/lib/handle-server-error'
import { ROLE } from '@/lib/roles'
import { requireServerSuccess } from '@/lib/server-error-message'
import { useAuthStore } from '@/stores/auth-store'

import { batchUpdateApiKeyDataMasking } from '../api'
import { resolveTokenDataMaskingMode } from '../lib'
import type { ApiKey, TokenDataMaskingMode } from '../types'
import { ApiKeysMultiDeleteDialog } from './api-keys-multi-delete-dialog'
import { useApiKeys } from './api-keys-provider'

type DataTableBulkActionsProps<TData> = {
  table: Table<TData>
}

export function DataTableBulkActions<TData>({
  table,
}: DataTableBulkActionsProps<TData>) {
  const { t } = useTranslation()
  const { resolveRealKeysBatch, triggerRefresh } = useApiKeys()
  const isRoot = useAuthStore(
    (state) => state.auth.user?.role === ROLE.SUPER_ADMIN
  )
  const [showDeleteConfirm, setShowDeleteConfirm] = useState(false)
  const [isCopying, setIsCopying] = useState(false)
  const [maskingAction, setMaskingAction] =
    useState<TokenDataMaskingMode | null>(null)
  const selectedRows = table.getFilteredSelectedRowModel().rows

  const handleBatchDataMasking = useCallback(
    async (mode: TokenDataMaskingMode) => {
      if (selectedRows.length === 0) return
      const targets = selectedRows
        .map((row) => row.original as ApiKey)
        .filter((item) => resolveTokenDataMaskingMode(item) !== mode)

      if (targets.length === 0) {
        table.resetRowSelection()
        toast.info(t('Selected API keys already match this setting'))
        return
      }

      setMaskingAction(mode)
      try {
        const batchSize = 200
        for (let i = 0; i < targets.length; i += batchSize) {
          const chunkIds = targets
            .slice(i, i + batchSize)
            .map((item) => item.id)
          requireServerSuccess(
            await batchUpdateApiKeyDataMasking(chunkIds, mode)
          )
        }
        table.resetRowSelection()
        triggerRefresh()
        if (mode === 'enabled') {
          toast.success(
            t('Enabled data masking for {{count}} API key(s)', {
              count: targets.length,
            })
          )
        } else if (mode === 'exempt') {
          toast.success(
            t('Exempted {{count}} API key(s) from data masking', {
              count: targets.length,
            })
          )
        } else {
          toast.success(
            t('Reset {{count}} API key(s) to inherit global data masking', {
              count: targets.length,
            })
          )
        }
      } catch (error) {
        handleServerError(error, t('Failed to update API keys'))
      } finally {
        setMaskingAction(null)
      }
    },
    [selectedRows, table, triggerRefresh, t]
  )

  const handleBatchCopy = useCallback(async () => {
    if (selectedRows.length === 0) return

    setIsCopying(true)
    try {
      const ids = selectedRows.map((row) => (row.original as ApiKey).id)
      const keysMap = await resolveRealKeysBatch(ids)

      const lines: string[] = []
      for (const row of selectedRows) {
        const apiKey = row.original as ApiKey
        const realKey = keysMap[apiKey.id]
        if (realKey) {
          lines.push(`${apiKey.name}\t${realKey}`)
        }
      }

      if (lines.length > 0) {
        const ok = await copyToClipboard(lines.join('\n'))
        if (ok) {
          toast.success(t('Copied {{count}} key(s)', { count: lines.length }))
        } else {
          toast.error(t('Failed to copy keys'))
        }
      }
    } catch {
      toast.error(t('Failed to copy keys'))
    } finally {
      setIsCopying(false)
    }
  }, [selectedRows, resolveRealKeysBatch, t])

  return (
    <>
      <BulkActionsToolbar table={table} entityName='API key'>
        <Tooltip>
          <TooltipTrigger
            render={
              <Button
                variant='outline'
                size='icon'
                className='size-8'
                onClick={handleBatchCopy}
                disabled={isCopying}
                aria-label={t('Copy selected keys')}
              />
            }
          >
            {isCopying ? (
              <Loader2 className='size-4 animate-spin' />
            ) : (
              <Copy className='size-4' />
            )}
          </TooltipTrigger>
          <TooltipContent>
            <p>{t('Copy selected keys')}</p>
          </TooltipContent>
        </Tooltip>

        {isRoot && (
          <>
            <Tooltip>
              <TooltipTrigger
                render={
                  <Button
                    variant='outline'
                    size='icon'
                    className='size-8'
                    onClick={() => void handleBatchDataMasking('enabled')}
                    disabled={maskingAction !== null}
                    aria-label={t('Enable data masking for selected keys')}
                  />
                }
              >
                {maskingAction === 'enabled' ? (
                  <Loader2 className='size-4 animate-spin' />
                ) : (
                  <ShieldCheck className='size-4 text-emerald-600 dark:text-emerald-400' />
                )}
              </TooltipTrigger>
              <TooltipContent>
                <p>{t('Enable data masking for selected keys')}</p>
              </TooltipContent>
            </Tooltip>

            <Tooltip>
              <TooltipTrigger
                render={
                  <Button
                    variant='outline'
                    size='icon'
                    className='size-8'
                    onClick={() => void handleBatchDataMasking('inherit')}
                    disabled={maskingAction !== null}
                    aria-label={t(
                      'Inherit global data masking for selected keys'
                    )}
                  />
                }
              >
                {maskingAction === 'inherit' ? (
                  <Loader2 className='size-4 animate-spin' />
                ) : (
                  <Shield className='size-4' />
                )}
              </TooltipTrigger>
              <TooltipContent>
                <p>{t('Inherit global data masking for selected keys')}</p>
              </TooltipContent>
            </Tooltip>

            <Tooltip>
              <TooltipTrigger
                render={
                  <Button
                    variant='outline'
                    size='icon'
                    className='size-8'
                    onClick={() => void handleBatchDataMasking('exempt')}
                    disabled={maskingAction !== null}
                    aria-label={t('Exempt selected keys from data masking')}
                  />
                }
              >
                {maskingAction === 'exempt' ? (
                  <Loader2 className='size-4 animate-spin' />
                ) : (
                  <ShieldOff className='size-4 text-amber-600 dark:text-amber-400' />
                )}
              </TooltipTrigger>
              <TooltipContent>
                <p>{t('Exempt selected keys from data masking')}</p>
              </TooltipContent>
            </Tooltip>
          </>
        )}

        <Tooltip>
          <TooltipTrigger
            render={
              <Button
                variant='destructive'
                size='icon'
                onClick={() => setShowDeleteConfirm(true)}
                className='size-8'
                aria-label={t('Delete selected API keys')}
              />
            }
          >
            <Trash2 />
            <span className='sr-only'>{t('Delete selected API keys')}</span>
          </TooltipTrigger>
          <TooltipContent>
            <p>{t('Delete selected API keys')}</p>
          </TooltipContent>
        </Tooltip>
      </BulkActionsToolbar>

      <ApiKeysMultiDeleteDialog
        open={showDeleteConfirm}
        onOpenChange={setShowDeleteConfirm}
        table={table}
      />
    </>
  )
}

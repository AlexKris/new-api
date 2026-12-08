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
import type { TFunction } from 'i18next'
import z from 'zod'

import {
  SERVICE_GROUP_STATUS,
  type ServiceGroupItem,
  type ServiceGroupUpsertPayload,
} from '../types'

const RESERVED_NAMES = new Set(['auto', 'all', 'null', '__default__'])

export function createGroupFormSchema(t: TFunction) {
  return z
    .object({
      name: z
        .string()
        .trim()
        .min(1, t('Group name is required'))
        .max(64, t('Group name cannot exceed 64 characters'))
        .refine(
          (val) => !/[\s,]/.test(val),
          t('Group name cannot contain spaces or commas')
        )
        .refine(
          (val) => !RESERVED_NAMES.has(val.toLowerCase()),
          t('This group name is reserved')
        ),
      description: z
        .string()
        .max(255, t('Description cannot exceed 255 characters')),
      enabled: z.boolean(),
      user_selectable: z.boolean(),
      ratio: z.string().trim().min(1, t('Billing ratio is required')),
      has_topup_ratio: z.boolean(),
      topup_ratio: z.string().trim(),
      has_rate_limit: z.boolean(),
      rate_limit_total: z.string().trim(),
      rate_limit_success: z.string().trim(),
    })
    .superRefine((values, ctx) => {
      const ratioNum = Number(values.ratio)
      if (!Number.isFinite(ratioNum) || ratioNum < 0) {
        ctx.addIssue({
          code: 'custom',
          path: ['ratio'],
          message: t('Ratio must be a non-negative number'),
        })
      }
      if (values.has_topup_ratio) {
        const topupNum = Number(values.topup_ratio)
        if (
          values.topup_ratio === '' ||
          !Number.isFinite(topupNum) ||
          topupNum < 0
        ) {
          ctx.addIssue({
            code: 'custom',
            path: ['topup_ratio'],
            message: t('Top-up ratio must be a non-negative number'),
          })
        }
      }
      if (values.has_rate_limit) {
        const total = Number(values.rate_limit_total || '0')
        const success = Number(values.rate_limit_success)
        if (!Number.isInteger(total) || total < 0) {
          ctx.addIssue({
            code: 'custom',
            path: ['rate_limit_total'],
            message: t('Total request limit must be a non-negative integer'),
          })
        }
        if (!Number.isInteger(success) || success < 1) {
          ctx.addIssue({
            code: 'custom',
            path: ['rate_limit_success'],
            message: t('Successful request limit must be at least 1'),
          })
        }
      }
    })
}

export type GroupFormValues = z.infer<ReturnType<typeof createGroupFormSchema>>

export function getDefaultGroupFormValues(
  item?: ServiceGroupItem
): GroupFormValues {
  if (!item) {
    return {
      name: '',
      description: '',
      enabled: true,
      user_selectable: true,
      ratio: '1',
      has_topup_ratio: false,
      topup_ratio: '1',
      has_rate_limit: false,
      rate_limit_total: '0',
      rate_limit_success: '100',
    }
  }
  return {
    name: item.name,
    description: item.description,
    enabled: item.status !== SERVICE_GROUP_STATUS.DISABLED,
    user_selectable: item.user_selectable,
    ratio: String(item.ratio),
    has_topup_ratio: item.has_topup_ratio,
    topup_ratio: String(item.topup_ratio ?? 1),
    has_rate_limit: item.rate_limit_success > 0,
    rate_limit_total: String(item.rate_limit_total),
    rate_limit_success:
      item.rate_limit_success > 0 ? String(item.rate_limit_success) : '100',
  }
}

export function toGroupUpsertPayload(
  values: GroupFormValues,
  existing?: ServiceGroupItem
): ServiceGroupUpsertPayload {
  const hasRate = values.has_rate_limit
  return {
    name: values.name.trim(),
    description: values.description.trim(),
    status: values.enabled
      ? SERVICE_GROUP_STATUS.ENABLED
      : SERVICE_GROUP_STATUS.DISABLED,
    user_selectable: values.user_selectable,
    ratio: Number(values.ratio),
    has_topup_ratio: values.has_topup_ratio,
    topup_ratio: values.has_topup_ratio ? Number(values.topup_ratio) : 1,
    auto_order: existing?.auto_order ?? 0,
    rate_limit_total: hasRate ? Number(values.rate_limit_total || '0') : 0,
    rate_limit_success: hasRate ? Number(values.rate_limit_success) : 0,
    special_ratios: existing?.special_ratios,
    special_usable: existing?.special_usable,
  }
}

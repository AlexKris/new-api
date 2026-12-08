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
export const SERVICE_GROUP_STATUS = {
  ENABLED: 1,
  DISABLED: 2,
} as const

export type ServiceGroupFilterTab = 'all' | 'enabled' | 'disabled' | 'internal'

export type ServiceGroupItem = {
  id: number
  name: string
  description: string
  status: number
  ratio: number
  has_topup_ratio: boolean
  topup_ratio: number
  user_selectable: boolean
  auto_order: number
  rate_limit_total: number
  rate_limit_success: number
  special_ratios?: Record<string, number>
  special_usable?: Record<string, string>
  aliases?: string[]
  enabled_token_count: number
  direct_token_count: number
  auto_token_count: number
  token_count: number
  enabled_channel_count: number
  channel_count: number
  enabled_user_count: number
  user_count: number
  manager_count: number
  subscription_plan_count: number
  created_at: number
  updated_at: number
}

export type ServiceGroupOverview = {
  items: ServiceGroupItem[]
  auto_selectable: boolean
  auto_description: string
  default_use_auto_group: boolean
  max_token_auto_groups: number
}

export type ServiceGroupUpsertPayload = {
  name: string
  description: string
  status: number
  ratio: number
  has_topup_ratio: boolean
  topup_ratio: number
  user_selectable: boolean
  auto_order: number
  rate_limit_total: number
  rate_limit_success: number
  special_ratios?: Record<string, number>
  special_usable?: Record<string, string>
}

export type AutoGroupSettingsPayload = {
  ordered_group_ids: number[]
  auto_selectable: boolean
  auto_description: string
  default_use_auto_group: boolean
  max_token_auto_groups: number
}

export function getTotalGroupReferences(item: ServiceGroupItem): number {
  return (
    item.token_count +
    item.channel_count +
    item.user_count +
    item.manager_count +
    item.subscription_plan_count
  )
}

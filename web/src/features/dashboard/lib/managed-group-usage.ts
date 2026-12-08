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
import { dateToUnixTimestamp, getEndOfDay, getStartOfDay } from '@/lib/time'

import type { ManagedGroupTokenUsageItem } from '../types'

export type ManagedGroupSortMetric = 'quota' | 'request_count' | 'token_used'

export interface ManagedGroupTokenUsageGroup {
  token_id: number
  token_name: string
  model_count: number
  use_groups: string[]
  request_count: number
  token_used: number
  quota: number
  details: ManagedGroupTokenUsageItem[]
}

export type ManagedGroupDateRangeError =
  | 'missing_date'
  | 'start_after_end'
  | 'range_too_long'

export type ManagedGroupDateRangeResult =
  | {
      ok: true
      start_timestamp: number
      end_timestamp: number
    }
  | {
      ok: false
      error: ManagedGroupDateRangeError
    }

const MILLISECONDS_PER_DAY = 24 * 60 * 60 * 1000
const MAX_MANAGED_GROUP_USAGE_CALENDAR_DAYS = 31

export function resolveManagedGroupUsageDateRange(
  startDate: Date | undefined,
  endDate: Date | undefined
): ManagedGroupDateRangeResult {
  if (!startDate || !endDate) {
    return { ok: false, error: 'missing_date' }
  }

  const startDay = Date.UTC(
    startDate.getFullYear(),
    startDate.getMonth(),
    startDate.getDate()
  )
  const endDay = Date.UTC(
    endDate.getFullYear(),
    endDate.getMonth(),
    endDate.getDate()
  )
  if (startDay > endDay) {
    return { ok: false, error: 'start_after_end' }
  }
  const calendarDayCount = (endDay - startDay) / MILLISECONDS_PER_DAY + 1
  if (calendarDayCount > MAX_MANAGED_GROUP_USAGE_CALENDAR_DAYS) {
    return { ok: false, error: 'range_too_long' }
  }

  return {
    ok: true,
    start_timestamp: dateToUnixTimestamp(getStartOfDay(startDate)),
    end_timestamp: dateToUnixTimestamp(getEndOfDay(endDate)),
  }
}

export function sortManagedGroupUsage(
  items: ManagedGroupTokenUsageItem[],
  metric: ManagedGroupSortMetric
): ManagedGroupTokenUsageItem[] {
  return [...items].sort(
    (left, right) =>
      right[metric] - left[metric] ||
      left.token_id - right.token_id ||
      left.model_name.localeCompare(right.model_name) ||
      left.use_group.localeCompare(right.use_group)
  )
}

export function groupManagedGroupUsageByToken(
  items: ManagedGroupTokenUsageItem[],
  metric: ManagedGroupSortMetric
): ManagedGroupTokenUsageGroup[] {
  const grouped = new Map<
    number,
    ManagedGroupTokenUsageGroup & {
      modelNames: Set<string>
      useGroupNames: Set<string>
    }
  >()

  for (const item of items) {
    let token = grouped.get(item.token_id)
    if (!token) {
      token = {
        token_id: item.token_id,
        token_name: item.token_name,
        model_count: 0,
        use_groups: [],
        request_count: 0,
        token_used: 0,
        quota: 0,
        details: [],
        modelNames: new Set<string>(),
        useGroupNames: new Set<string>(),
      }
      grouped.set(item.token_id, token)
    }
    token.request_count += item.request_count
    token.token_used += item.token_used
    token.quota += item.quota
    token.details.push(item)
    token.modelNames.add(item.model_name)
    token.useGroupNames.add(item.use_group)
  }

  return [...grouped.values()]
    .map(({ modelNames, useGroupNames, ...token }) => ({
      ...token,
      model_count: modelNames.size,
      use_groups: [...useGroupNames].sort(),
      details: sortManagedGroupUsage(token.details, metric),
    }))
    .sort(
      (left, right) =>
        right[metric] - left[metric] || left.token_id - right.token_id
    )
}

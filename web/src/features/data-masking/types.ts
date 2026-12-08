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
import type { UsageLog } from '@/features/usage-logs/data/schema'

export type DataMaskingTimePreset = '24h' | '7d' | '14d' | '30d' | 'custom'

export type DataMaskingViewTab = 'values' | 'dictionary' | 'tokens'

export interface DataMaskingDashboardParams {
  start_timestamp: number
  end_timestamp: number
  username?: string
  token_id?: number
  token_name?: string
  empty_token?: number
  group?: string
  keyword?: string
  tz_offset?: number
}

export interface DataMaskingDashboardSummary {
  total_requests: number
  scanned_requests: number
  hit_requests: number
  replaced_requests: number
  verified_requests: number
  severe_requests: number
  novel_severe_requests: number
  incomplete_requests: number
  unverified_requests: number
  distinct_severe_values: number
  distinct_privacy_values: number
  distinct_total_values: number
  total_replaced_hits: number
  total_detected_hits: number
  total_skipped_code_hits: number
  dictionary_configured_count: number
  dictionary_hit_count: number
  items_truncated: boolean
  backfill_in_progress: boolean
  coverage_start_timestamp?: number
}

export interface DataMaskingTrendPoint {
  timestamp: number
  total_requests: number
  scanned_requests: number
  hit_requests: number
  replaced_requests: number
  severe_requests: number
  novel_severe_requests: number
}

export interface DataMaskingCategoryStat {
  category: string
  is_severe: boolean
  distinct_values: number
  configured_count?: number
  log_count: number
  replaced_hits: number
  detected_hits: number
  skipped_code_hits: number
}

export interface DataMaskingValueStat {
  category: string
  is_severe: boolean
  value_key: string
  preview: string
  placeholder?: string
  log_count: number
  replaced_hits: number
  detected_hits: number
  skipped_code_hits: number
  token_count: number
  top_tokens?: string[]
  first_seen_at: number
  last_seen_at: number
}

export interface DataMaskingDictionaryStat {
  source: string
  value_key: string
  placeholder: string
  configured: boolean
  log_count: number
  replaced_hits: number
  detected_hits: number
  skipped_code_hits: number
  token_count: number
  top_tokens?: string[]
  last_seen_at?: number
}

export interface DataMaskingTokenStat {
  token_id: number
  token_name: string
  user_id: number
  username: string
  hit_log_count: number
  distinct_severe_values: number
  distinct_privacy_values: number
  total_hits: number
  categories: string[]
  last_seen_at: number
}

export interface DataMaskingDashboardResponse {
  granularity: 'hour' | 'day'
  summary: DataMaskingDashboardSummary
  trend: DataMaskingTrendPoint[]
  categories: DataMaskingCategoryStat[]
  items: DataMaskingValueStat[]
  dictionary_items: DataMaskingDictionaryStat[]
  tokens: DataMaskingTokenStat[]
}

export interface DataMaskingItemLogsParams extends DataMaskingDashboardParams {
  p?: number
  page_size?: number
  value_key?: string
  category?: string
  action?: string
  include_skipped?: number
}

export interface DataMaskingMatchedLog extends UsageLog {
  matched_count: number
}

export interface DataMaskingItemLogsPage {
  items: DataMaskingMatchedLog[]
  total: number
  page: number
  page_size: number
}

export interface ActiveLogDrilldown {
  title: string
  subtitle?: string
  category?: string
  valueKey?: string
  tokenId?: number
  tokenName?: string
  username?: string
  emptyToken?: boolean
  action?: string
}

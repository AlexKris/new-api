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
import { api } from '@/lib/api'
import { requireServerSuccess } from '@/lib/server-error-message'

import type {
  DataMaskingDashboardParams,
  DataMaskingDashboardResponse,
  DataMaskingItemLogsPage,
  DataMaskingItemLogsParams,
  DataMaskingMatchedLog,
} from './types'

interface ApiEnvelope<T> {
  success: boolean
  message?: string
  data?: T
}

export async function getDataMaskingDashboard(
  params: DataMaskingDashboardParams
): Promise<DataMaskingDashboardResponse> {
  const res = await api.get<ApiEnvelope<DataMaskingDashboardResponse>>(
    '/api/data_masking/dashboard',
    { params }
  )
  const checked = requireServerSuccess(res.data)
  if (!checked.data) {
    throw new Error('Empty dashboard response')
  }
  return checked.data
}

export async function getDataMaskingItemLogs(
  params: DataMaskingItemLogsParams
): Promise<DataMaskingItemLogsPage> {
  const res = await api.get<
    ApiEnvelope<{
      items?: Array<Partial<DataMaskingMatchedLog>>
      total?: number
      page?: number
      page_size?: number
    }>
  >('/api/data_masking/item_logs', { params })
  const checked = requireServerSuccess(res.data)
  const payload = checked.data ?? {}
  const rawItems = Array.isArray(payload.items) ? payload.items : []
  const normalized: DataMaskingMatchedLog[] = rawItems.map((item) => ({
    id: Number(item.id ?? 0),
    user_id: Number(item.user_id ?? 0),
    created_at: Number(item.created_at ?? 0),
    type: Number(item.type ?? 2),
    content: typeof item.content === 'string' ? item.content : '',
    username: typeof item.username === 'string' ? item.username : '',
    token_name: typeof item.token_name === 'string' ? item.token_name : '',
    model_name: typeof item.model_name === 'string' ? item.model_name : '',
    quota: Number(item.quota ?? 0),
    prompt_tokens: Number(item.prompt_tokens ?? 0),
    completion_tokens: Number(item.completion_tokens ?? 0),
    use_time: Number(item.use_time ?? 0),
    is_stream: Boolean(item.is_stream),
    channel: Number(item.channel ?? 0),
    channel_name:
      typeof item.channel_name === 'string' ? item.channel_name : '',
    token_id: Number(item.token_id ?? 0),
    group: typeof item.group === 'string' ? item.group : '',
    ip: typeof item.ip === 'string' ? item.ip : '',
    other: typeof item.other === 'string' ? item.other : '',
    request_id: typeof item.request_id === 'string' ? item.request_id : '',
    upstream_request_id:
      typeof item.upstream_request_id === 'string'
        ? item.upstream_request_id
        : '',
    matched_count: Number(item.matched_count ?? 0),
  }))

  return {
    items: normalized,
    total: Number(payload.total ?? 0),
    page: Number(payload.page ?? params.p ?? 1),
    page_size: Number(payload.page_size ?? params.page_size ?? 20),
  }
}

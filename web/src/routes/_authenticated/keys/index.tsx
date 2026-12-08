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
import { createFileRoute, redirect } from '@tanstack/react-router'
import z from 'zod'

import { ApiKeys } from '@/features/keys'
import {
  API_KEY_STATUS_OPTIONS,
  DEFAULT_API_KEY_STATUS_FILTER,
} from '@/features/keys/constants'
import { useAuthStore } from '@/stores/auth-store'

const DEFAULT_API_KEY_STATUS_SEARCH = DEFAULT_API_KEY_STATUS_FILTER as [
  `${number}`,
  ...`${number}`[],
]

const apiKeySearchSchema = z.object({
  page: z.number().optional().catch(1),
  pageSize: z.number().optional().catch(undefined),
  status: z
    .array(z.enum(API_KEY_STATUS_OPTIONS.map((s) => s.value as `${number}`)))
    .optional()
    .default(DEFAULT_API_KEY_STATUS_SEARCH)
    .catch(DEFAULT_API_KEY_STATUS_SEARCH),
  group: z.array(z.string()).optional().catch([]),
  filter: z.string().optional().catch(''),
  token: z.string().optional().catch(''),
})

export const Route = createFileRoute('/_authenticated/keys/')({
  beforeLoad: () => {
    if (
      useAuthStore.getState().auth.user?.permissions?.managed_group_usage ===
      true
    ) {
      throw redirect({
        to: '/dashboard/$section',
        params: { section: 'managed-groups' },
      })
    }
  },
  validateSearch: apiKeySearchSchema,
  component: ApiKeys,
})

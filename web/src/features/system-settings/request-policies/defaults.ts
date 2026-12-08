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
import type { ChannelAffinitySettings } from '../general/channel-affinity/types'
import type { SecuritySettings } from '../types'

export type RetrySettings = {
  RetryTimes: number
  AutomaticRetryStatusCodes: string
}
export type HealthSettings = {
  ChannelDisableThreshold: string
  AutomaticDisableChannelEnabled: boolean
  AutomaticEnableChannelEnabled: boolean
  AutomaticDisableKeywords: string
  AutomaticDisableStatusCodes: string
  'monitor_setting.auto_test_channel_enabled': boolean
  'monitor_setting.auto_test_channel_minutes': number
  'monitor_setting.channel_test_concurrency': number
  'monitor_setting.channel_test_mode':
    | 'scheduled_all'
    | 'auto_ban_only'
    | 'passive_recovery'
}
export type FilteringSettings = Pick<
  SecuritySettings,
  'CheckSensitiveEnabled' | 'CheckSensitiveOnPromptEnabled' | 'SensitiveWords'
>
// Keep in sync with service/datamask.Categories() on the server.
export const DATA_MASKING_CATEGORIES = [
  'secret_prefix',
  'secret_keyword',
  'password',
  'private_key',
  'jwt',
  'connection_string',
  'phone',
  'id_card',
  'bank_card',
  'email',
  'uscc',
  'private_ip',
  'dictionary',
] as const
export type DataMaskingCategory = (typeof DATA_MASKING_CATEGORIES)[number]
export const DEFAULT_DATA_MASKING_REPLACE_CATEGORIES: readonly DataMaskingCategory[] =
  DATA_MASKING_CATEGORIES.filter(
    (category) =>
      category !== 'private_ip' &&
      category !== 'password' &&
      category !== 'secret_keyword'
  )
export type DataMaskingSettings = {
  'data_masking_setting.mode': 'off' | 'detect' | 'replace'
  'data_masking_setting.all_tokens': boolean
  'data_masking_setting.categories': string
  'data_masking_setting.replace_categories': string
  'data_masking_setting.max_body_bytes': number
  'data_masking_setting.dictionary': string
}
export type RequestPolicySettings = RetrySettings &
  HealthSettings &
  FilteringSettings &
  DataMaskingSettings &
  Pick<ChannelAffinitySettings, keyof ChannelAffinitySettings>

export const defaultRequestPolicySettings: RequestPolicySettings = {
  RetryTimes: 0,
  AutomaticRetryStatusCodes:
    '100-199,300-399,401-407,409-499,500-503,505-523,525-599',
  ChannelDisableThreshold: '',
  AutomaticDisableChannelEnabled: false,
  AutomaticEnableChannelEnabled: false,
  AutomaticDisableKeywords: '',
  AutomaticDisableStatusCodes: '401',
  'monitor_setting.auto_test_channel_enabled': false,
  'monitor_setting.auto_test_channel_minutes': 10,
  'monitor_setting.channel_test_concurrency': 1,
  'monitor_setting.channel_test_mode': 'scheduled_all',
  'channel_affinity_setting.enabled': false,
  'channel_affinity_setting.session_mode': '',
  'channel_affinity_setting.switch_on_success': true,
  'channel_affinity_setting.keep_on_channel_disabled': false,
  'channel_affinity_setting.max_entries': 100000,
  'channel_affinity_setting.default_ttl_seconds': 3600,
  'channel_affinity_setting.rules': '[]',
  CheckSensitiveEnabled: false,
  CheckSensitiveOnPromptEnabled: false,
  SensitiveWords: '',
  'data_masking_setting.mode': 'off',
  'data_masking_setting.all_tokens': false,
  'data_masking_setting.categories': JSON.stringify(
    DEFAULT_DATA_MASKING_REPLACE_CATEGORIES
  ),
  'data_masking_setting.replace_categories': JSON.stringify(
    DEFAULT_DATA_MASKING_REPLACE_CATEGORIES
  ),
  'data_masking_setting.max_body_bytes': 2097152,
  'data_masking_setting.dictionary': '[]',
}

// Labels are looked up at render time; the keys are registered in
// src/i18n/static-keys.ts.
export const DATA_MASKING_LABEL_KEYS: Record<DataMaskingCategory, string> = {
  secret_prefix: 'Secret key prefixes',
  secret_keyword: 'Secret keywords',
  password: 'Passwords',
  private_key: 'Private keys',
  jwt: 'JWT tokens',
  connection_string: 'Connection strings',
  phone: 'Phone numbers (mainland China)',
  id_card: 'ID card numbers (mainland China)',
  bank_card: 'Bank card numbers',
  email: 'Email addresses',
  uscc: 'Unified social credit codes',
  private_ip: 'Private IP addresses',
  dictionary: 'Dictionary words',
}

export const DATA_MASKING_PLACEHOLDER_EXAMPLES: Record<
  DataMaskingCategory,
  string
> = {
  secret_prefix: '[SECRET_a1b2c3d4]',
  secret_keyword: '[SECRET_a1b2c3d4]',
  password: '[SECRET_a1b2c3d4]',
  private_key: '[SECRET_a1b2c3d4]',
  jwt: '[SECRET_a1b2c3d4]',
  connection_string: 'scheme://user:[SECRET_a1b2c3d4]@host',
  phone: '[PHONE_a1b2c3d4]',
  id_card: '[IDCARD_a1b2c3d4]',
  bank_card: '[BANKCARD_a1b2c3d4]',
  email: '[EMAIL_a1b2c3d4]',
  uscc: '[USCC_a1b2c3d4]',
  private_ip: '[HOST_a1b2c3d4]',
  dictionary: '[ENTITY_a1b2c3d4]',
}

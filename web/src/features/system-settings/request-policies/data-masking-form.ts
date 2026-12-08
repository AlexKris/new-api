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
import * as z from 'zod'

import {
  DATA_MASKING_CATEGORIES,
  DEFAULT_DATA_MASKING_REPLACE_CATEGORIES,
  type DataMaskingSettings,
} from './defaults'

function splitDictionaryMapping(line: string): {
  source: string
  target: string
  mapped: boolean
} {
  const arrowEq = line.indexOf('=>')
  if (arrowEq >= 0) {
    return {
      source: line.slice(0, arrowEq).trim(),
      target: line.slice(arrowEq + 2).trim(),
      mapped: true,
    }
  }
  const arrowDash = line.indexOf('->')
  if (arrowDash >= 0) {
    return {
      source: line.slice(0, arrowDash).trim(),
      target: line.slice(arrowDash + 2).trim(),
      mapped: true,
    }
  }
  return { source: line, target: '', mapped: false }
}

export function createDataMaskingSchema(
  t: TFunction | ((key: string) => string)
) {
  return z
    .object({
      detect: z.boolean(),
      allTokens: z.boolean(),
      replace: z.boolean(),
      categories: z.array(z.string()),
      replaceCategories: z.array(z.string()),
      maxBodyBytes: z.coerce.number().int(),
      dictionary: z.string(),
    })
    .superRefine((values, ctx) => {
      const parsedEntries: Array<{
        sourceLower: string
        targetLower: string
        mapped: boolean
      }> = []
      const seenTargets = new Map<string, string>()

      for (const rawLine of values.dictionary.split('\n')) {
        const line = rawLine.trim()
        if (!line || line.startsWith('#')) continue
        const parsed = splitDictionaryMapping(line)
        if (parsed.mapped && (!parsed.source || !parsed.target)) {
          ctx.addIssue({
            code: 'custom',
            path: ['dictionary'],
            message: t(
              'Dictionary mapping must include both source term and replacement text.'
            ),
          })
          return
        }
        const sourceLower = parsed.source.toLowerCase()
        if (!sourceLower) continue
        const targetLower = parsed.mapped ? parsed.target.toLowerCase() : ''

        if (parsed.mapped && targetLower.includes(sourceLower)) {
          ctx.addIssue({
            code: 'custom',
            path: ['dictionary'],
            message: t(
              'Dictionary replacement text must not contain the source term.'
            ),
          })
          return
        }

        const canonicalTarget = parsed.mapped ? parsed.target : ''
        const prevTarget = seenTargets.get(sourceLower)
        if (prevTarget !== undefined) {
          if (prevTarget !== canonicalTarget) {
            ctx.addIssue({
              code: 'custom',
              path: ['dictionary'],
              message: t(
                'Duplicate dictionary source term has conflicting replacement text.'
              ),
            })
            return
          }
          continue
        }
        seenTargets.set(sourceLower, canonicalTarget)
        parsedEntries.push({
          sourceLower,
          targetLower,
          mapped: parsed.mapped,
        })
      }

      for (let i = 0; i < parsedEntries.length; i++) {
        const current = parsedEntries[i]
        if (!current.mapped) continue
        for (let j = 0; j < parsedEntries.length; j++) {
          if (
            i !== j &&
            current.targetLower.includes(parsedEntries[j].sourceLower)
          ) {
            ctx.addIssue({
              code: 'custom',
              path: ['dictionary'],
              message: t(
                'Dictionary replacement text must not trigger another dictionary term.'
              ),
            })
            return
          }
        }
      }
    })
}

export const dataMaskingSchema = createDataMaskingSchema((key: string) => key)

export type DataMaskingFormValues = z.output<typeof dataMaskingSchema>
export type DataMaskingFormInput = z.input<typeof dataMaskingSchema>

function parseStringList(
  value: string | undefined,
  fallback: readonly string[] = []
): string[] {
  if (value === undefined) return [...fallback]
  try {
    const parsed: unknown = JSON.parse(value)
    if (!Array.isArray(parsed)) return []
    return parsed.filter((item): item is string => typeof item === 'string')
  } catch {
    return []
  }
}

export function toDataMaskingFormValues(
  settings: DataMaskingSettings
): DataMaskingFormInput {
  const mode = settings['data_masking_setting.mode']
  return {
    detect: mode === 'detect' || mode === 'replace',
    allTokens: settings['data_masking_setting.all_tokens'] === true,
    replace: mode === 'replace',
    categories: parseStringList(settings['data_masking_setting.categories']),
    replaceCategories: parseStringList(
      settings['data_masking_setting.replace_categories'],
      DEFAULT_DATA_MASKING_REPLACE_CATEGORIES
    ),
    maxBodyBytes: settings['data_masking_setting.max_body_bytes'],
    dictionary: parseStringList(
      settings['data_masking_setting.dictionary']
    ).join('\n'),
  }
}

function normalizeDictionaryWords(raw: string): string[] {
  const seen = new Set<string>()
  const words: string[] = []
  for (const rawLine of raw.split('\n')) {
    const line = rawLine.trim()
    if (!line || line.startsWith('#')) continue
    const parsed = splitDictionaryMapping(line)
    const key = parsed.source.toLowerCase()
    if (!key || seen.has(key)) continue
    seen.add(key)
    if (parsed.mapped && parsed.target) {
      words.push(`${parsed.source} => ${parsed.target}`)
    } else {
      words.push(parsed.source)
    }
  }
  return words
}

function resolveMode(values: DataMaskingFormValues): string {
  if (!values.detect) return 'off'
  if (values.replace) return 'replace'
  return 'detect'
}

// Option strings are normalised here so that saving an untouched form never
// rewrites a key whose stored value only differs in spacing or order.
export function toDataMaskingOptionValues(
  values: DataMaskingFormValues
): Record<string, string> {
  const categories = DATA_MASKING_CATEGORIES.filter((category) =>
    values.categories.includes(category)
  )
  const replaceCategories = DATA_MASKING_CATEGORIES.filter((category) =>
    values.replaceCategories.includes(category)
  )
  const words = normalizeDictionaryWords(values.dictionary)
  return {
    'data_masking_setting.mode': resolveMode(values),
    'data_masking_setting.all_tokens': String(values.allTokens),
    'data_masking_setting.categories': JSON.stringify(categories),
    'data_masking_setting.replace_categories':
      JSON.stringify(replaceCategories),
    'data_masking_setting.max_body_bytes': String(values.maxBodyBytes),
    'data_masking_setting.dictionary': JSON.stringify(words),
  }
}

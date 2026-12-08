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
const EMAIL_DOMAIN_PATTERN = /^@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+$/

function splitGraphemes(input: string): string[] {
  if (typeof Intl !== 'undefined' && typeof Intl.Segmenter === 'function') {
    const segmenter = new Intl.Segmenter(undefined, { granularity: 'grapheme' })
    const segments: string[] = []
    for (const part of segmenter.segment(input)) {
      segments.push(part.segment)
    }
    return segments
  }
  return [...input]
}

function maskEmailValue(raw: string): string {
  const atIndex = raw.lastIndexOf('@')
  if (atIndex <= 0) {
    return '********'
  }
  const localPart = raw.slice(0, atIndex)
  const domain = raw.slice(atIndex)
  if (localPart.includes('@') || !EMAIL_DOMAIN_PATTERN.test(domain)) {
    return '********'
  }
  const localChars = splitGraphemes(localPart)
  if (localChars.length <= 1) {
    return `***${domain}`
  }
  return `${localChars[0]}***${domain}`
}

function maskBoundedProportion(
  chars: string[],
  desiredPrefix: number,
  desiredSuffix: number
): string {
  const total = chars.length
  if (total < 8) {
    return '********'
  }
  // Guarantee at least half of graphemes remain hidden.
  const maxVisible = Math.floor(total / 2)
  let prefixLen = desiredPrefix
  let suffixLen = desiredSuffix
  if (prefixLen + suffixLen > maxVisible) {
    prefixLen = Math.max(1, Math.floor(maxVisible / 2))
    suffixLen = Math.max(1, maxVisible - prefixLen)
  }
  const hiddenCount = Math.min(12, Math.max(4, total - prefixLen - suffixLen))
  const stars = '*'.repeat(hiddenCount)
  return `${chars.slice(0, prefixLen).join('')}${stars}${chars.slice(-suffixLen).join('')}`
}

/**
 * Formats a matched preview value for display in the Masking Dashboard and
 * nested log dialogs. Dictionary entries remain readable by default; secrets
 * and PII enforce strict visible-character caps unless `sensitiveVisible` is true.
 */
export function formatDisplayValue(
  preview: string,
  category: string,
  sensitiveVisible: boolean
): string {
  if (!preview) {
    return '-'
  }
  if (sensitiveVisible || category === 'dictionary') {
    return preview
  }
  if (category === 'email') {
    return maskEmailValue(preview)
  }

  const chars = splitGraphemes(preview)
  if (category === 'phone') {
    if (preview.startsWith('+')) {
      return maskBoundedProportion(chars, 3, 2)
    }
    return maskBoundedProportion(chars, 2, 2)
  }
  if (
    category === 'id_card' ||
    category === 'bank_card' ||
    category === 'uscc'
  ) {
    if (chars.length < 12) {
      return maskBoundedProportion(chars, 2, 2)
    }
    return maskBoundedProportion(chars, 4, 4)
  }

  // Unstructured credentials (passwords, API keys, JWTs, DSNs, private keys):
  // <= 8 chars: 0% visible; 9..15 chars: <= 22% visible; >= 16 chars: <= 25% visible.
  if (chars.length <= 8) {
    return '********'
  }
  if (chars.length <= 15) {
    return `${chars[0]}******${chars.at(-1) ?? ''}`
  }
  return `${chars.slice(0, 2).join('')}********${chars.slice(-2).join('')}`
}

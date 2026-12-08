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
export type ArchiveEntryKind =
  | 'message'
  | 'tool_call'
  | 'tool_result'
  | 'reasoning'

export type ArchiveEntryRole = 'system' | 'user' | 'assistant' | 'tool'

export interface ArchiveEntry {
  kind: ArchiveEntryKind
  role: ArchiveEntryRole
  text: string
  name?: string
}

export interface ReadableArchiveContent {
  latestInput: ArchiveEntry | null
  context: ArchiveEntry[]
  output: ArchiveEntry[]
}

interface SseEvent {
  event: string
  data: unknown
  rawData: string
}

const AUTO_FORMAT_LIMIT = 1024 * 1024

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
}

function stringValue(value: unknown): string {
  if (typeof value === 'string') return value
  if (value == null) return ''
  try {
    return JSON.stringify(value, null, 2)
  } catch {
    return String(value)
  }
}

function contentText(value: unknown): string {
  if (typeof value === 'string') return value
  if (!Array.isArray(value)) return stringValue(value)

  const parts: string[] = []
  for (const item of value) {
    if (typeof item === 'string') {
      parts.push(item)
      continue
    }
    if (!isRecord(item)) continue
    const type = stringValue(item.type)
    if (
      type === 'text' ||
      type === 'input_text' ||
      type === 'output_text' ||
      type === 'thinking'
    ) {
      const text = stringValue(item.text || item.thinking)
      if (text) parts.push(text)
      continue
    }
    if (type === 'tool_result' || type === 'tool_use') continue
    if (type === 'input_image' || type === 'image') parts.push('[image]')
    if (type === 'input_file' || type === 'file') parts.push('[file]')
  }
  return parts.join('\n')
}

function normalizeRole(value: unknown): ArchiveEntryRole {
  if (value === 'system') return 'system'
  if (value === 'assistant') return 'assistant'
  if (value === 'tool') return 'tool'
  return 'user'
}

function appendMessageEntries(
  entries: ArchiveEntry[],
  roleValue: unknown,
  content: unknown
) {
  const role = normalizeRole(roleValue)
  if (Array.isArray(content)) {
    for (const block of content) {
      if (!isRecord(block)) continue
      const type = stringValue(block.type)
      if (type === 'tool_use') {
        entries.push({
          kind: 'tool_call',
          role: 'assistant',
          name: stringValue(block.name),
          text: stringValue(block.input),
        })
        continue
      }
      if (type === 'tool_result') {
        entries.push({
          kind: 'tool_result',
          role: 'tool',
          text: contentText(block.content),
        })
        continue
      }
      if (type === 'thinking' || type === 'reasoning') {
        const text = stringValue(block.thinking || block.text || block.summary)
        if (text) entries.push({ kind: 'reasoning', role, text })
        continue
      }
    }
  }

  const text = contentText(content)
  if (text) entries.push({ kind: 'message', role, text })
}

function appendToolCalls(entries: ArchiveEntry[], value: unknown) {
  if (!Array.isArray(value)) return
  for (const toolCall of value) {
    if (!isRecord(toolCall)) continue
    const fn = isRecord(toolCall.function) ? toolCall.function : toolCall
    entries.push({
      kind: 'tool_call',
      role: 'assistant',
      name: stringValue(fn.name),
      text: stringValue(fn.arguments || fn.input),
    })
  }
}

function parseRequestObject(
  request: Record<string, unknown>,
  relayFormat: string
): ArchiveEntry[] {
  const entries: ArchiveEntry[] = []
  if (request.instructions != null) {
    appendMessageEntries(entries, 'system', request.instructions)
  }
  if (request.system != null) {
    appendMessageEntries(entries, 'system', request.system)
  }

  const source = relayFormat.startsWith('openai_responses')
    ? request.input
    : request.messages
  if (typeof source === 'string') {
    entries.push({ kind: 'message', role: 'user', text: source })
    return entries
  }
  if (!Array.isArray(source)) return entries

  for (const item of source) {
    if (!isRecord(item)) continue
    const type = stringValue(item.type)
    if (type === 'function_call') {
      entries.push({
        kind: 'tool_call',
        role: 'assistant',
        name: stringValue(item.name),
        text: stringValue(item.arguments),
      })
      continue
    }
    if (type === 'function_call_output') {
      entries.push({
        kind: 'tool_result',
        role: 'tool',
        text: stringValue(item.output),
      })
      continue
    }
    if (type === 'reasoning') {
      const text = contentText(item.summary || item.content)
      if (text) entries.push({ kind: 'reasoning', role: 'assistant', text })
      continue
    }

    appendMessageEntries(entries, item.role, item.content)
    appendToolCalls(entries, item.tool_calls)
    if (item.role === 'tool' && item.content != null) {
      let index = entries.length - 1
      while (
        index >= 0 &&
        (entries[index].kind !== 'message' || entries[index].role !== 'tool')
      ) {
        index--
      }
      if (index >= 0) entries[index].kind = 'tool_result'
    }
  }
  return entries
}

function parseResponseItems(value: unknown): ArchiveEntry[] {
  if (!Array.isArray(value)) return []
  const entries: ArchiveEntry[] = []
  for (const item of value) {
    if (!isRecord(item)) continue
    const type = stringValue(item.type)
    if (type === 'function_call' || type === 'tool_use') {
      entries.push({
        kind: 'tool_call',
        role: 'assistant',
        name: stringValue(item.name),
        text: stringValue(item.arguments || item.input),
      })
      continue
    }
    if (type === 'reasoning') {
      const text = contentText(item.summary || item.content)
      if (text) entries.push({ kind: 'reasoning', role: 'assistant', text })
      continue
    }
    appendMessageEntries(entries, item.role || 'assistant', item.content)
  }
  return entries
}

function parseResponseObject(
  response: Record<string, unknown>,
  relayFormat: string
): ArchiveEntry[] {
  if (relayFormat.startsWith('openai_responses')) {
    return parseResponseItems(response.output)
  }
  if (relayFormat === 'claude') {
    const entries: ArchiveEntry[] = []
    appendMessageEntries(entries, 'assistant', response.content)
    return entries
  }

  const entries: ArchiveEntry[] = []
  if (!Array.isArray(response.choices)) return entries
  for (const choice of response.choices) {
    if (!isRecord(choice) || !isRecord(choice.message)) continue
    appendMessageEntries(entries, 'assistant', choice.message.content)
    appendToolCalls(entries, choice.message.tool_calls)
  }
  return entries
}

function parseSseEvents(body: string): SseEvent[] {
  const events: SseEvent[] = []
  let event = ''
  let dataLines: string[] = []
  const flush = () => {
    if (dataLines.length === 0) {
      event = ''
      return
    }
    const rawData = dataLines.join('\n').trim()
    dataLines = []
    if (!rawData || rawData === '[DONE]') {
      event = ''
      return
    }
    let data: unknown = rawData
    try {
      data = JSON.parse(rawData) as unknown
    } catch {
      // Preserve non-JSON SSE data for the raw view.
    }
    events.push({ event, data, rawData })
    event = ''
  }

  for (const line of body.split(/\r?\n/)) {
    if (line === '') {
      flush()
      continue
    }
    if (line.startsWith('event:')) {
      event = line.slice(6).trim()
      continue
    }
    if (line.startsWith('data:')) dataLines.push(line.slice(5).trimStart())
  }
  flush()
  return events
}

function parseResponsesStream(events: SseEvent[]): ArchiveEntry[] {
  const text: string[] = []
  const completedItems: unknown[] = []
  let completedResponse: Record<string, unknown> | null = null
  for (const event of events) {
    if (!isRecord(event.data)) continue
    const type = stringValue(event.data.type || event.event)
    if (type === 'response.output_text.delta') {
      text.push(stringValue(event.data.delta))
    } else if (type === 'response.output_item.done') {
      completedItems.push(event.data.item)
    } else if (type === 'response.completed' && isRecord(event.data.response)) {
      completedResponse = event.data.response
    }
  }

  let entries = parseResponseItems(completedItems)
  const textOutput = text.join('')
  if (textOutput) {
    entries = entries.filter((entry) => entry.kind !== 'message')
    entries.unshift({ kind: 'message', role: 'assistant', text: textOutput })
  }
  if (entries.length === 0 && completedResponse) {
    return parseResponseItems(completedResponse.output)
  }
  return entries
}

function parseChatStream(events: SseEvent[]): ArchiveEntry[] {
  const text: string[] = []
  const toolCalls = new Map<number, { name: string; arguments: string[] }>()
  for (const event of events) {
    if (!isRecord(event.data) || !Array.isArray(event.data.choices)) continue
    for (const choice of event.data.choices) {
      if (!isRecord(choice) || !isRecord(choice.delta)) continue
      const content = contentText(choice.delta.content)
      if (content) text.push(content)
      if (!Array.isArray(choice.delta.tool_calls)) continue
      for (const toolCall of choice.delta.tool_calls) {
        if (!isRecord(toolCall)) continue
        const index = typeof toolCall.index === 'number' ? toolCall.index : 0
        const current = toolCalls.get(index) ?? { name: '', arguments: [] }
        const fn = isRecord(toolCall.function) ? toolCall.function : toolCall
        current.name ||= stringValue(fn.name)
        const args = stringValue(fn.arguments)
        if (args) current.arguments.push(args)
        toolCalls.set(index, current)
      }
    }
  }

  const entries: ArchiveEntry[] = []
  const textOutput = text.join('')
  if (textOutput) {
    entries.push({ kind: 'message', role: 'assistant', text: textOutput })
  }
  for (const [, toolCall] of [...toolCalls.entries()].sort(
    ([a], [b]) => a - b
  )) {
    entries.push({
      kind: 'tool_call',
      role: 'assistant',
      name: toolCall.name,
      text: toolCall.arguments.join(''),
    })
  }
  return entries
}

function parseClaudeStream(events: SseEvent[]): ArchiveEntry[] {
  const blocks = new Map<
    number,
    { kind: ArchiveEntryKind; name: string; chunks: string[] }
  >()
  for (const event of events) {
    if (!isRecord(event.data)) continue
    const type = stringValue(event.data.type || event.event)
    const index = typeof event.data.index === 'number' ? event.data.index : 0
    if (type === 'content_block_start' && isRecord(event.data.content_block)) {
      const block = event.data.content_block
      const blockType = stringValue(block.type)
      let kind: ArchiveEntryKind = 'message'
      if (blockType === 'tool_use') kind = 'tool_call'
      if (blockType === 'thinking') kind = 'reasoning'
      let initial = stringValue(block.text || block.thinking)
      if (
        !initial &&
        blockType === 'tool_use' &&
        isRecord(block.input) &&
        Object.keys(block.input).length > 0
      ) {
        initial = stringValue(block.input)
      }
      blocks.set(index, {
        kind,
        name: stringValue(block.name),
        chunks: initial ? [initial] : [],
      })
      continue
    }
    if (type !== 'content_block_delta' || !isRecord(event.data.delta)) continue
    const delta = event.data.delta
    const block = blocks.get(index) ?? { kind: 'message', name: '', chunks: [] }
    const chunk = stringValue(
      delta.text || delta.thinking || delta.partial_json
    )
    if (chunk) block.chunks.push(chunk)
    if (delta.type === 'input_json_delta') block.kind = 'tool_call'
    if (delta.type === 'thinking_delta') block.kind = 'reasoning'
    blocks.set(index, block)
  }

  return [...blocks.entries()]
    .sort(([a], [b]) => a - b)
    .map(([, block]): ArchiveEntry => {
      const role: ArchiveEntryRole =
        block.kind === 'tool_result' ? 'tool' : 'assistant'
      return {
        kind: block.kind,
        role,
        name: block.name || undefined,
        text: block.chunks.join(''),
      }
    })
    .filter((entry) => entry.text || entry.name)
}

function parseResponseBody(body: string, relayFormat: string): ArchiveEntry[] {
  const trimmed = body.trim()
  if (!trimmed) return []
  const events = parseSseEvents(trimmed)
  if (events.length > 0) {
    if (relayFormat.startsWith('openai_responses')) {
      return parseResponsesStream(events)
    }
    if (relayFormat === 'claude') return parseClaudeStream(events)
    return parseChatStream(events)
  }

  try {
    const parsed = JSON.parse(trimmed) as unknown
    if (!isRecord(parsed)) return []
    return parseResponseObject(parsed, relayFormat)
  } catch {
    return []
  }
}

export function parseReadableArchiveContent(
  requestBody: string,
  responseBody: string,
  relayFormat: string
): ReadableArchiveContent {
  let requestEntries: ArchiveEntry[] = []
  try {
    const parsed = JSON.parse(requestBody) as unknown
    if (isRecord(parsed)) {
      requestEntries = parseRequestObject(parsed, relayFormat)
    }
  } catch {
    // Truncated or non-JSON requests remain available in the raw view.
  }

  let latestIndex = -1
  for (let index = requestEntries.length - 1; index >= 0; index--) {
    if (
      requestEntries[index].role === 'user' ||
      requestEntries[index].role === 'tool'
    ) {
      latestIndex = index
      break
    }
  }
  if (latestIndex < 0 && requestEntries.length > 0) {
    latestIndex = requestEntries.length - 1
  }

  return {
    latestInput: latestIndex >= 0 ? requestEntries[latestIndex] : null,
    context: requestEntries.filter((_, index) => index !== latestIndex),
    output: parseResponseBody(responseBody, relayFormat),
  }
}

export function formatArchiveBody(body: string): {
  text: string
  formatted: boolean
  tooLarge: boolean
} {
  const trimmed = body.trim()
  if (!trimmed) return { text: '', formatted: false, tooLarge: false }
  if (body.length > AUTO_FORMAT_LIMIT) {
    return { text: body, formatted: false, tooLarge: true }
  }

  const events = parseSseEvents(trimmed)
  if (events.length > 0) {
    const text = events
      .map((event) => {
        const prefix = event.event ? `event: ${event.event}\n` : ''
        const data =
          isRecord(event.data) || Array.isArray(event.data)
            ? JSON.stringify(event.data, null, 2)
            : event.rawData
        return `${prefix}data: ${data}`
      })
      .join('\n\n')
    return { text, formatted: true, tooLarge: false }
  }

  try {
    return {
      text: JSON.stringify(JSON.parse(trimmed), null, 2),
      formatted: true,
      tooLarge: false,
    }
  } catch {
    return { text: body, formatted: false, tooLarge: false }
  }
}

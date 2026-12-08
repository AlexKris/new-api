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
import assert from 'node:assert/strict'

import { describe, test } from 'vitest'

import {
  formatArchiveBody,
  parseReadableArchiveContent,
} from '../archive-content'

describe('parseReadableArchiveContent', () => {
  test('extracts the latest Responses input without duplicating stream snapshots', () => {
    const request = JSON.stringify({
      instructions: 'Follow the repository rules.',
      input: [
        {
          role: 'user',
          type: 'message',
          content: [{ type: 'input_text', text: 'First request' }],
        },
        {
          role: 'assistant',
          type: 'message',
          content: [{ type: 'output_text', text: 'First answer' }],
        },
        {
          role: 'user',
          type: 'message',
          content: [{ type: 'input_text', text: 'Continue' }],
        },
      ],
    })
    const response = [
      'event: response.output_text.delta',
      'data: {"type":"response.output_text.delta","delta":"Final "}',
      '',
      'event: response.output_text.delta',
      'data: {"type":"response.output_text.delta","delta":"answer"}',
      '',
      'event: response.output_item.done',
      'data: {"type":"response.output_item.done","item":{"type":"message","role":"assistant","content":[{"type":"output_text","text":"Final answer"}]}}',
      '',
      'event: response.completed',
      'data: {"type":"response.completed","response":{"output":[{"type":"message","role":"assistant","content":[{"type":"output_text","text":"Final answer"}]}]}}',
      '',
    ].join('\n')

    const parsed = parseReadableArchiveContent(
      request,
      response,
      'openai_responses'
    )

    assert.equal(parsed.latestInput?.text, 'Continue')
    assert.deepEqual(
      parsed.context.map((entry) => entry.text),
      ['Follow the repository rules.', 'First request', 'First answer']
    )
    assert.deepEqual(
      parsed.output.map((entry) => entry.text),
      ['Final answer']
    )
  })

  test('extracts OpenAI chat tool calls and keeps the tool result as latest input', () => {
    const request = JSON.stringify({
      messages: [
        { role: 'user', content: 'Inspect the file' },
        {
          role: 'assistant',
          content: '',
          tool_calls: [
            { function: { name: 'read_file', arguments: '{"path":"a.txt"}' } },
          ],
        },
        { role: 'tool', content: 'file contents' },
      ],
    })
    const response = JSON.stringify({
      choices: [{ message: { role: 'assistant', content: 'Done' } }],
    })

    const parsed = parseReadableArchiveContent(request, response, 'openai')

    assert.equal(parsed.latestInput?.kind, 'tool_result')
    assert.equal(
      parsed.context.some((entry) => entry.name === 'read_file'),
      true
    )
    assert.equal(
      parsed.context.some((entry) => entry.text === 'file contents'),
      false
    )
    assert.equal(parsed.output[0]?.text, 'Done')
  })

  test('assembles Claude text and tool-use stream blocks', () => {
    const request = JSON.stringify({
      system: 'Be concise.',
      messages: [{ role: 'user', content: 'Read the file' }],
    })
    const response = [
      'event: content_block_start',
      'data: {"type":"content_block_start","index":0,"content_block":{"type":"text","text":"Checking "}}',
      '',
      'event: content_block_delta',
      'data: {"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"now"}}',
      '',
      'event: content_block_start',
      'data: {"type":"content_block_start","index":1,"content_block":{"type":"tool_use","name":"Read","input":{}}}',
      '',
      'event: content_block_delta',
      'data: {"type":"content_block_delta","index":1,"delta":{"type":"input_json_delta","partial_json":"{\\"file_path\\":\\"a.txt\\"}"}}',
      '',
    ].join('\n')

    const parsed = parseReadableArchiveContent(request, response, 'claude')

    assert.equal(parsed.latestInput?.text, 'Read the file')
    assert.equal(parsed.output[0]?.text, 'Checking now')
    assert.deepEqual(parsed.output[1], {
      kind: 'tool_call',
      role: 'assistant',
      name: 'Read',
      text: '{"file_path":"a.txt"}',
    })
  })

  test('returns an empty readable view for truncated or non-JSON data', () => {
    const parsed = parseReadableArchiveContent(
      '{"input":[',
      'not-json',
      'openai_responses'
    )

    assert.deepEqual(parsed, { latestInput: null, context: [], output: [] })
  })
})

describe('formatArchiveBody', () => {
  test('pretty-prints JSON and SSE data', () => {
    assert.match(formatArchiveBody('{"a":1}').text, /\n {2}"a": 1\n/)
    const formatted = formatArchiveBody(
      'event: test\ndata: {"type":"test","value":1}\n\n'
    )

    assert.equal(formatted.formatted, true)
    assert.match(formatted.text, /"value": 1/)
  })
})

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

import { resolveRequestClient } from '../request-client'

describe('resolveRequestClient', () => {
  const cases = [
    ['codex_cli_rs/0.134.0 (macOS)', 'Codex CLI', '0.134.0'],
    [
      'codex_vscode/0.119.0-alpha.28 (CentOS)',
      'Codex VS Code',
      '0.119.0-alpha.28',
    ],
    ['Codex Desktop/0.142.5 (Mac OS 26.1.0; arm64)', 'Codex App', '0.142.5'],
    ['claude-code/2.1.3', 'Claude Code', '2.1.3'],
    ['github-copilot-chat/0.32.0', 'GitHub Copilot Chat', '0.32.0'],
    ['copilot/1.302.0', 'GitHub Copilot', '1.302.0'],
    ['codex/0.150.0', 'Codex', '0.150.0'],
  ] as const

  for (const [userAgent, name, version] of cases) {
    test(`recognizes ${name} from its user agent`, () => {
      assert.deepEqual(
        resolveRequestClient({
          client_name: 'Unknown',
          user_agent: userAgent,
        }),
        { name, version }
      )
    })
  }

  test('falls back to the server-provided client when the user agent is unknown', () => {
    assert.deepEqual(
      resolveRequestClient({
        client_name: 'Internal SDK',
        client_version: '4.2.0',
        user_agent: 'internal-sdk/4.2.0',
      }),
      { name: 'Internal SDK', version: '4.2.0' }
    )
  })
})

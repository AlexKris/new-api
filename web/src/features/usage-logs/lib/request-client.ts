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
import type { LogOtherData } from '../types'

const CLIENT_PATTERNS: Array<{ name: string; pattern: RegExp }> = [
  {
    name: 'Codex App',
    pattern:
      /(?:^|[\s(;])codex[ _-]desktop(?:[/\s]+v?([0-9][0-9A-Za-z.+-]*))?/i,
  },
  {
    name: 'Codex VS Code',
    pattern: /(?:^|[\s(;])codex_vscode(?:[/\s]+v?([0-9][0-9A-Za-z.+-]*))?/i,
  },
  {
    name: 'Codex CLI',
    pattern:
      /(?:^|[\s(;])(?:codex_cli_rs|codex-cli)(?:[/\s]+v?([0-9][0-9A-Za-z.+-]*))?/i,
  },
  {
    name: 'Claude Code',
    pattern:
      /(?:^|[\s(;])claude(?:-code|_cli|-cli)(?:[/\s]+v?([0-9][0-9A-Za-z.+-]*))?/i,
  },
  {
    name: 'GitHub Copilot Chat',
    pattern:
      /(?:^|[\s(;])(?:github[-_ ]?)?copilot[-_ ]?chat(?:[/\s]+v?([0-9][0-9A-Za-z.+-]*))?/i,
  },
  {
    name: 'GitHub Copilot',
    pattern:
      /(?:^|[\s(;])(?:github[-_ ]?)?copilot(?:[/\s]+v?([0-9][0-9A-Za-z.+-]*))?/i,
  },
  {
    name: 'Codex',
    pattern: /(?:^|[\s(;])codex(?:[/\s]+v?([0-9][0-9A-Za-z.+-]*))?/i,
  },
]

export function resolveRequestClient(other: LogOtherData | null): {
  name: string
  version: string
} {
  const storedName = other?.client_name ?? 'Unknown'
  const storedVersion = other?.client_version ?? ''
  const userAgent = other?.user_agent ?? ''

  for (const candidate of CLIENT_PATTERNS) {
    const match = candidate.pattern.exec(userAgent)
    if (!match) continue
    return {
      name: candidate.name,
      version: match[1] || storedVersion,
    }
  }

  return { name: storedName, version: storedVersion }
}

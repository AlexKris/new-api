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

import { createInstance } from 'i18next'
import { act } from 'react'
import { createRoot } from 'react-dom/client'
import { I18nextProvider, initReactI18next } from 'react-i18next'
import { afterAll, test } from 'vitest'

import {
  DEFAULT_CURRENCY_CONFIG,
  useSystemConfigStore,
} from '@/stores/system-config-store'

import { DynamicPricingBreakdown } from '../dynamic-pricing-breakdown'
import { ModelPerfBadge } from '../model-perf-badge'

const i18n = createInstance()
await i18n.use(initReactI18next).init({ lng: 'en', resources: {} })

const previousConfig = useSystemConfigStore.getState().config
useSystemConfigStore.getState().setConfig({ currency: DEFAULT_CURRENCY_CONFIG })

afterAll(() => {
  useSystemConfigStore.setState({ config: previousConfig })
})

test('pricing tiers and request rules keep their existing nodes when new content is prepended', async () => {
  const host = document.createElement('div')
  document.body.append(host)
  const root = createRoot(host)
  const original =
    '(tier("standard", p * 2 + c * 4)) * (header("X-Tier") == "standard" ? 2 : 1)'
  const prepended =
    '(p < 100 ? tier("small", p * 1 + c * 2) : tier("standard", p * 2 + c * 4)) * (header("X-Tier") == "small" ? 0.5 : 1) * (header("X-Tier") == "standard" ? 2 : 1)'
  try {
    await act(async () =>
      root.render(
        <I18nextProvider i18n={i18n}>
          <DynamicPricingBreakdown billingExpr={original} />
        </I18nextProvider>
      )
    )
    const findTierCard = (label: string) => {
      let card = [...host.querySelectorAll('span, div')].find(
        (element) => element.textContent === label
      )
      while (card && !card.textContent?.includes('$2.0000')) {
        card = card.parentElement ?? undefined
      }
      return card
    }
    const row = findTierCard('standard')
    const rule = host.querySelector('li')
    assert.ok(row)
    assert.ok(rule)
    assert.ok(row.textContent?.includes('$2.0000'))
    assert.ok(rule.textContent?.includes('2x'))
    await act(async () =>
      root.render(
        <I18nextProvider i18n={i18n}>
          <DynamicPricingBreakdown billingExpr={prepended} />
        </I18nextProvider>
      )
    )
    assert.ok(findTierCard('small'))
    assert.equal(host.querySelectorAll('li').length, 2)
    assert.ok(
      findTierCard('standard') === row,
      'The existing tier keeps its card'
    )
    assert.ok(
      host.querySelectorAll('li')[1] === rule,
      'The existing condition keeps its list item'
    )
  } finally {
    await act(async () => root.unmount())
    host.remove()
  }
})

test('identical conditional multipliers remain separate when one duplicate is removed', async () => {
  const host = document.createElement('div')
  document.body.append(host)
  const root = createRoot(host)
  const base = '(tier("standard", p * 2 + c * 4))'
  const factor = '(header("X-Tier") == "standard" ? 2 : 1)'
  try {
    await act(async () =>
      root.render(
        <I18nextProvider i18n={i18n}>
          <DynamicPricingBreakdown
            billingExpr={`${base} * ${factor} * ${factor}`}
          />
        </I18nextProvider>
      )
    )
    const first = host.querySelector('li')
    assert.ok(first)
    assert.equal(host.querySelectorAll('li').length, 2)
    await act(async () =>
      root.render(
        <I18nextProvider i18n={i18n}>
          <DynamicPricingBreakdown billingExpr={`${base} * ${factor}`} />
        </I18nextProvider>
      )
    )
    assert.equal(host.querySelectorAll('li').length, 1)
    assert.ok(
      host.querySelector('li') === first,
      'Removing a duplicate preserves the retained condition'
    )
    assert.ok(first.textContent?.includes('2x'))
  } finally {
    await act(async () => root.unmount())
    host.remove()
  }
})

test('performance badge keeps three chronological status slots as finite samples arrive', async () => {
  const host = document.createElement('div')
  document.body.append(host)
  const root = createRoot(host)
  const perf = { avg_latency_ms: 500, avg_tps: 50, success_rate: 100 }
  try {
    await act(async () =>
      root.render(
        <I18nextProvider i18n={i18n}>
          <ModelPerfBadge perf={perf} />
        </I18nextProvider>
      )
    )
    const status = () => host.querySelector('[role="img"]')
    const slots = () => [...(status()?.querySelectorAll('span') ?? [])]
    assert.equal(status()?.textContent, '—')
    const series = [
      { ts: 1, success_rate: 70 },
      { ts: 2, success_rate: 99 },
    ]
    await act(async () =>
      root.render(
        <I18nextProvider i18n={i18n}>
          <ModelPerfBadge perf={{ ...perf, recent_success_series: series }} />
        </I18nextProvider>
      )
    )
    assert.equal(status()?.getAttribute('aria-label'), 'Success rate')
    const bars = slots()
    assert.equal(bars.length, 2)
    await act(async () =>
      root.render(
        <I18nextProvider i18n={i18n}>
          <ModelPerfBadge
            perf={{
              ...perf,
              recent_success_series: [
                ...series,
                { ts: 3, success_rate: Number.NaN },
                { ts: 4, success_rate: 100 },
              ],
            }}
          />
        </I18nextProvider>
      )
    )
    const updatedBars = slots()
    assert.equal(updatedBars.length, 3)
    assert.ok(
      bars.every((bar, index) => bar === updatedBars[index]),
      'Existing samples keep their nodes and non-finite samples are skipped'
    )
  } finally {
    await act(async () => root.unmount())
    host.remove()
  }
})

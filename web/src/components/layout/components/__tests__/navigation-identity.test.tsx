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

import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import {
  createMemoryHistory,
  createRootRoute,
  createRouter,
  RouterContextProvider,
} from '@tanstack/react-router'
import { createInstance } from 'i18next'
import { act } from 'react'
import { createRoot } from 'react-dom/client'
import { I18nextProvider, initReactI18next } from 'react-i18next'
import { afterEach, test } from 'vitest'

import { useSystemConfigStore } from '@/stores/system-config-store'

import { Footer } from '../footer'
import { NavLinkList } from '../nav-link-item'
import { PublicHeader } from '../public-header'

const i18n = createInstance()
await i18n.use(initReactI18next).init({ lng: 'en', resources: {} })
let root: ReturnType<typeof createRoot> | undefined
const queryClients: QueryClient[] = []
const originalSystemConfig = useSystemConfigStore.getState()
async function render(children: import('react').ReactNode) {
  const host = document.createElement('div')
  document.body.append(host)
  root = createRoot(host)
  const mountedRoot = root
  await act(async () =>
    mountedRoot.render(
      <I18nextProvider i18n={i18n}>{children}</I18nextProvider>
    )
  )
  return host
}
afterEach(async () => {
  await act(async () => root?.unmount())
  root = undefined
  document.body.replaceChildren()
  for (const queryClient of queryClients) queryClient.clear()
  queryClients.length = 0
  useSystemConfigStore.setState(originalSystemConfig, true)
})
async function renderPublicLayout(children: import('react').ReactNode) {
  const queryClient = new QueryClient({
    defaultOptions: { queries: { retry: false } },
  })
  queryClients.push(queryClient)
  queryClient.setQueryData(
    ['status'],
    {
      HeaderNavModules: {
        home: false,
        console: false,
        pricing: false,
        rankings: false,
        docs: false,
        about: false,
      },
      announcements_enabled: false,
    },
    { updatedAt: Date.now() + 60000 }
  )
  queryClient.setQueryData(
    ['notice'],
    { success: true, data: '' },
    { updatedAt: Date.now() + 60000 }
  )
  useSystemConfigStore.setState({
    config: {
      ...originalSystemConfig.config,
      logo: '',
      footerHtml: '',
      demoSiteEnabled: true,
    },
    loading: false,
  })
  const router = createRouter({
    history: createMemoryHistory({ initialEntries: ['/'] }),
    routeTree: createRootRoute(),
  })
  await router.load()
  const wrap = (content: import('react').ReactNode) => (
    <QueryClientProvider client={queryClient}>
      <RouterContextProvider router={router}>{content}</RouterContextProvider>
    </QueryClientProvider>
  )
  const host = await render(wrap(children))
  return { host, wrap }
}

test('duplicate navigation destinations and labels retain their nodes when a different link is prepended', async () => {
  const links = [
    { title: 'Home', href: '/', external: true },
    { title: 'Docs', href: '/', external: true },
    { title: 'Docs', href: '/', external: true },
  ]
  const host = await render(<NavLinkList links={links} />)
  const initial = [...host.querySelectorAll('a')]
  assert.equal(initial.length, 3)
  const mountedRoot = root
  assert.ok(mountedRoot)
  await act(async () =>
    mountedRoot.render(
      <I18nextProvider i18n={i18n}>
        <NavLinkList
          links={[
            { title: 'Earlier', href: '/earlier', external: true },
            ...links,
          ]}
        />
      </I18nextProvider>
    )
  )
  const after = [...host.querySelectorAll('a')]
  assert.equal(after.length, 4)
  assert.deepEqual(
    after.slice(1).map((link, index) => link === initial[index]),
    [true, true, true]
  )
  assert.deepEqual(
    after.map((link) => link.getAttribute('href')),
    ['/earlier', '/', '/', '/']
  )
  assert.equal(
    after.every((link) => link.rel === 'noopener noreferrer'),
    true
  )
})

test('PublicHeader preserves repeated desktop and mobile navigation nodes after a different destination is prepended', async () => {
  const links = [
    { title: 'Docs', href: '/same', external: true },
    { title: 'Docs', href: '/same', external: true },
  ]
  const props = {
    showThemeSwitch: false,
    showLanguageSwitcher: false,
    showAuthButtons: false,
    showNotifications: false,
    logo: <span>Fixture logo</span>,
    siteName: 'Fixture site',
  }
  const { host, wrap } = await renderPublicLayout(
    <PublicHeader {...props} navLinks={links} />
  )
  const before = [...host.querySelectorAll('a[href="/same"]')]
  assert.equal(before.length, 4)
  const mountedRoot = root
  assert.ok(mountedRoot)
  await act(async () =>
    mountedRoot.render(
      <I18nextProvider i18n={i18n}>
        {wrap(
          <PublicHeader
            {...props}
            navLinks={[
              { title: 'Earlier', href: '/earlier', external: true },
              ...links,
            ]}
          />
        )}
      </I18nextProvider>
    )
  )
  const remaining = [...host.querySelectorAll('a[href="/same"]')]
  assert.equal(host.querySelectorAll('a[href="/earlier"]').length, 2)
  assert.deepEqual(
    remaining.map((node, index) => node === before[index]),
    [true, true, true, true]
  )
  assert.equal(
    remaining.every(
      (node) => node.getAttribute('rel') === 'noopener noreferrer'
    ),
    true
  )
})

test('Footer preserves duplicate columns and links when another column and link are prepended', async () => {
  const repeatedLink = {
    text: 'Repeated',
    href: 'https://example.invalid/repeated',
  }
  const columns = [
    { title: 'Docs', links: [repeatedLink, { ...repeatedLink }] },
    { title: 'Docs', links: [{ ...repeatedLink }] },
  ]
  const { host, wrap } = await renderPublicLayout(<Footer columns={columns} />)
  const before = [
    ...host.querySelectorAll('a[href="https://example.invalid/repeated"]'),
  ]
  assert.equal(before.length, 3)
  const columnNodes = [...host.querySelectorAll('ul')].map(
    (list) => list.parentElement
  )
  assert.equal(columnNodes.length, 2)
  const mountedRoot = root
  assert.ok(mountedRoot)
  const nextColumns = [
    { title: 'Earlier', links: [] },
    {
      ...columns[0],
      links: [
        { text: 'Earlier', href: 'https://example.invalid/earlier' },
        ...columns[0].links,
      ],
    },
    columns[1],
  ]
  await act(async () =>
    mountedRoot.render(
      <I18nextProvider i18n={i18n}>
        {wrap(<Footer columns={nextColumns} />)}
      </I18nextProvider>
    )
  )
  const remaining = [
    ...host.querySelectorAll('a[href="https://example.invalid/repeated"]'),
  ]
  const remainingColumns = [...host.querySelectorAll('ul')]
    .slice(1)
    .map((list) => list.parentElement)
  assert.deepEqual(
    remaining.map((node, index) => node === before[index]),
    [true, true, true]
  )
  assert.deepEqual(
    remainingColumns.map((node, index) => node === columnNodes[index]),
    [true, true]
  )
  assert.ok(
    host.querySelector('a[href="https://github.com/QuantumNous/new-api"]')
  )
  assert.equal(
    remaining.every(
      (node) => node.getAttribute('rel') === 'noopener noreferrer'
    ),
    true
  )
})

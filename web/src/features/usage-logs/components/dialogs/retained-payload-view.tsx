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
import { useQuery } from '@tanstack/react-query'
import {
  Bot,
  Braces,
  Check,
  ChevronRight,
  Copy,
  History,
  ShieldOff,
  User,
  Wrench,
} from 'lucide-react'
import { useMemo, useState, type ReactNode } from 'react'
import { useTranslation } from 'react-i18next'

import { Alert, AlertDescription, AlertTitle } from '@/components/ui/alert'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import {
  Collapsible,
  CollapsibleContent,
  CollapsibleTrigger,
} from '@/components/ui/collapsible'
import { Skeleton } from '@/components/ui/skeleton'
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs'
import { useCopyToClipboard } from '@/hooks/use-copy-to-clipboard'

import { getRelayCallArchive } from '../../api'
import {
  formatArchiveBody,
  parseReadableArchiveContent,
  type ArchiveEntry,
} from '../../lib/archive-content'

function formatBytes(value: string): string {
  const bytes = new TextEncoder().encode(value).length
  if (bytes < 1024) return `${bytes} B`
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KiB`
  return `${(bytes / 1024 / 1024).toFixed(1)} MiB`
}

function entryLabel(entry: ArchiveEntry, t: (key: string) => string): string {
  if (entry.kind === 'tool_call') return t('Tool Call')
  if (entry.kind === 'tool_result') return t('Tool Result')
  if (entry.kind === 'reasoning') return t('Reasoning')
  if (entry.role === 'system') return t('System')
  if (entry.role === 'assistant') return t('Assistant')
  if (entry.role === 'tool') return t('Tool')
  return t('User')
}

function keyedArchiveEntries(entries: ArchiveEntry[]) {
  const occurrences = new Map<string, number>()
  return entries.map((entry) => {
    const signature = JSON.stringify([
      entry.kind,
      entry.role,
      entry.name ?? '',
      entry.text,
    ])
    const occurrence = (occurrences.get(signature) ?? 0) + 1
    occurrences.set(signature, occurrence)
    return { entry, key: `${signature}-${occurrence}` }
  })
}

function ArchiveEntryView(props: { entry: ArchiveEntry }) {
  const { t } = useTranslation()
  const { copiedText, copyToClipboard } = useCopyToClipboard({ notify: false })
  const isTool =
    props.entry.kind === 'tool_call' || props.entry.kind === 'tool_result'
  let Icon = User
  if (props.entry.role === 'assistant') Icon = Bot
  if (isTool) Icon = Wrench

  return (
    <div className='border-border/70 min-w-0 border-b py-3 last:border-b-0'>
      <div className='mb-2 flex min-w-0 items-center justify-between gap-2'>
        <div className='flex min-w-0 items-center gap-2'>
          <Icon
            className='text-muted-foreground size-3.5 shrink-0'
            aria-hidden
          />
          <span className='text-xs font-semibold'>
            {entryLabel(props.entry, t)}
          </span>
          {props.entry.name && (
            <Badge variant='outline' className='max-w-64 font-mono'>
              <span className='truncate'>{props.entry.name}</span>
            </Badge>
          )}
        </div>
        <Button
          variant='ghost'
          size='icon'
          className='size-7 shrink-0'
          onClick={() => copyToClipboard(props.entry.text)}
          title={t('Copy to clipboard')}
          aria-label={t('Copy to clipboard')}
        >
          {copiedText === props.entry.text ? (
            <Check className='size-3.5 text-green-600' />
          ) : (
            <Copy className='size-3.5' />
          )}
        </Button>
      </div>
      <pre className='min-w-0 overflow-x-auto font-mono text-xs leading-relaxed break-words whitespace-pre-wrap'>
        {props.entry.text || '-'}
      </pre>
    </div>
  )
}

function EntryGroup(props: {
  title: string
  icon: ReactNode
  entries: ArchiveEntry[]
}) {
  if (props.entries.length === 0) return null
  return (
    <section className='min-w-0'>
      <div className='text-muted-foreground flex items-center gap-1.5 border-b pb-2 text-xs font-medium'>
        {props.icon}
        {props.title}
      </div>
      {keyedArchiveEntries(props.entries).map(({ entry, key }) => (
        <ArchiveEntryView key={key} entry={entry} />
      ))}
    </section>
  )
}

function ContextHistory(props: { entries: ArchiveEntry[] }) {
  const { t } = useTranslation()
  if (props.entries.length === 0) return null
  return (
    <Collapsible className='group/history border-border/70 border-t pt-1'>
      <CollapsibleTrigger className='hover:bg-muted/50 flex w-full items-center gap-2 rounded px-1 py-2 text-left text-xs font-medium'>
        <ChevronRight className='size-3.5 transition-transform group-data-[panel-open]/history:rotate-90' />
        <History className='size-3.5' />
        {t('Context History')} ({props.entries.length})
      </CollapsibleTrigger>
      <CollapsibleContent className='px-1 pb-1'>
        {keyedArchiveEntries(props.entries).map(({ entry, key }) => (
          <ArchiveEntryView key={key} entry={entry} />
        ))}
      </CollapsibleContent>
    </Collapsible>
  )
}

function RawBodyViewer(props: {
  body: string
  truncated: boolean
  truncationMessage: string
}) {
  const { t } = useTranslation()
  const { copiedText, copyToClipboard } = useCopyToClipboard({ notify: false })
  const [mode, setMode] = useState<'formatted' | 'original'>('formatted')
  const formatted = useMemo(() => formatArchiveBody(props.body), [props.body])
  const visibleText = mode === 'formatted' ? formatted.text : props.body

  return (
    <div className='min-w-0 space-y-2'>
      <div className='flex flex-wrap items-center justify-between gap-2'>
        <div className='flex items-center gap-2'>
          <Tabs
            value={mode}
            onValueChange={(value) =>
              setMode(value === 'original' ? 'original' : 'formatted')
            }
          >
            <TabsList className='h-8'>
              <TabsTrigger value='formatted' className='px-2 text-xs'>
                {t('Formatted')}
              </TabsTrigger>
              <TabsTrigger value='original' className='px-2 text-xs'>
                {t('Original')}
              </TabsTrigger>
            </TabsList>
          </Tabs>
          <span className='text-muted-foreground font-mono text-[11px]'>
            {formatBytes(props.body)}
          </span>
        </div>
        <Button
          variant='outline'
          size='sm'
          className='h-8 gap-1.5'
          onClick={() => copyToClipboard(props.body)}
        >
          {copiedText === props.body ? (
            <Check className='size-3.5 text-green-600' />
          ) : (
            <Copy className='size-3.5' />
          )}
          {t('Copy')}
        </Button>
      </div>
      {props.truncated && (
        <p className='text-xs text-amber-600 dark:text-amber-400'>
          {props.truncationMessage}
        </p>
      )}
      {mode === 'formatted' && formatted.tooLarge && (
        <p className='text-muted-foreground text-xs'>
          {t('Content is too large to format automatically.')}
        </p>
      )}
      <pre className='bg-muted/30 max-h-[52dvh] min-h-72 min-w-0 overflow-auto rounded-md border p-3 font-mono text-[11px] leading-relaxed whitespace-pre'>
        {visibleText || '-'}
      </pre>
    </div>
  )
}

export function RetainedPayloadView(props: {
  requestId: string
  enabled: boolean
  policyDisabled: boolean
}) {
  const { t } = useTranslation()
  const archiveQuery = useQuery({
    queryKey: ['relay-call-archive', props.requestId],
    queryFn: () => getRelayCallArchive(props.requestId),
    enabled: props.enabled && !props.policyDisabled && Boolean(props.requestId),
    staleTime: 0,
    retry: false,
  })
  const archive = archiveQuery.data
  const payloadRetentionDisabled =
    props.policyDisabled || archive?.payload_retention_disabled === true
  const readable = useMemo(
    () =>
      parseReadableArchiveContent(
        archive?.request_body ?? '',
        archive?.response_body ?? '',
        archive?.relay_format ?? ''
      ),
    [archive]
  )
  const hasReadableContent =
    readable.latestInput != null ||
    readable.context.length > 0 ||
    readable.output.length > 0
  const archiveErrorMessage =
    archiveQuery.error instanceof Error ? archiveQuery.error.message : ''

  if (payloadRetentionDisabled) {
    return (
      <Alert className='my-2'>
        <ShieldOff aria-hidden />
        <AlertTitle>
          {t('Full input/output retention is disabled for this API key.')}
        </AlertTitle>
        <AlertDescription>
          {t('Usage, billing, and error metadata are still recorded.')}
        </AlertDescription>
      </Alert>
    )
  }

  if (archiveQuery.isFetching) {
    return (
      <div className='space-y-3 py-2'>
        <Skeleton className='h-28 w-full' />
        <Skeleton className='h-40 w-full' />
      </div>
    )
  }
  if (archiveQuery.isError) {
    return (
      <p className='text-muted-foreground py-6 text-center text-sm'>
        {archiveErrorMessage || t('Failed to load retained input/output.')}
      </p>
    )
  }
  if (!archive) {
    return (
      <p className='text-muted-foreground py-6 text-center text-sm'>
        {t('No retained input/output is available for this log.')}
      </p>
    )
  }

  return (
    <Tabs defaultValue='readable' className='min-w-0 gap-3'>
      <TabsList className='h-9'>
        <TabsTrigger value='readable' className='gap-1.5 px-3 text-xs'>
          <Bot className='size-3.5' />
          {t('Readable View')}
        </TabsTrigger>
        <TabsTrigger value='raw' className='gap-1.5 px-3 text-xs'>
          <Braces className='size-3.5' />
          {t('Raw Data')}
        </TabsTrigger>
      </TabsList>

      <TabsContent value='readable' className='min-w-0 space-y-4'>
        {!hasReadableContent && (
          <p className='text-muted-foreground py-8 text-center text-sm'>
            {t(
              'No readable content was found. View the raw data for complete details.'
            )}
          </p>
        )}
        {readable.latestInput && (
          <EntryGroup
            title={t('Latest User Input')}
            icon={<User className='size-3.5' />}
            entries={[readable.latestInput]}
          />
        )}
        <EntryGroup
          title={t('Model Output')}
          icon={<Bot className='size-3.5' />}
          entries={readable.output}
        />
        <ContextHistory entries={readable.context} />
      </TabsContent>

      <TabsContent value='raw' className='min-w-0'>
        <Tabs defaultValue='request' className='min-w-0 gap-3'>
          <TabsList variant='line'>
            <TabsTrigger value='request'>{t('Input')}</TabsTrigger>
            <TabsTrigger value='response'>{t('Output')}</TabsTrigger>
          </TabsList>
          <TabsContent value='request'>
            <RawBodyViewer
              body={archive.request_body}
              truncated={archive.request_truncated}
              truncationMessage={t('The retained request body was truncated.')}
            />
          </TabsContent>
          <TabsContent value='response'>
            <RawBodyViewer
              body={archive.response_body}
              truncated={archive.response_truncated}
              truncationMessage={t('The retained response body was truncated.')}
            />
          </TabsContent>
        </Tabs>
      </TabsContent>
    </Tabs>
  )
}

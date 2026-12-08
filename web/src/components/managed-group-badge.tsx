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
import { GroupBadge } from '@/components/group-badge'
import {
  Tooltip,
  TooltipContent,
  TooltipProvider,
  TooltipTrigger,
} from '@/components/ui/tooltip'
import { cn } from '@/lib/utils'

interface ManagedGroupBadgeProps {
  group: string
  description?: string
  className?: string
}

export function ManagedGroupBadge(props: ManagedGroupBadgeProps) {
  const group = props.group.trim()
  const label = props.description?.trim() || group
  const badge = (
    <GroupBadge
      group={group}
      label={label}
      size='sm'
      copyable={false}
      className={cn('max-w-[240px]', props.className)}
    />
  )

  if (!group || label === group) return badge

  return (
    <TooltipProvider delay={300}>
      <Tooltip>
        <TooltipTrigger
          render={
            <span className='inline-flex max-w-full min-w-0' tabIndex={0} />
          }
        >
          {badge}
        </TooltipTrigger>
        <TooltipContent side='top' className='max-w-72'>
          <div className='space-y-0.5'>
            <div>{label}</div>
            <div className='text-background/70 font-mono'>{group}</div>
          </div>
        </TooltipContent>
      </Tooltip>
    </TooltipProvider>
  )
}

import { useState } from "react"
import { Check, ChevronsUpDown, Server } from "lucide-react"
import type { Cluster } from "../api/client"
import { syncLabel } from "../lib/syncState"
import { cn } from "../lib/utils"
import {
  Command,
  CommandEmpty,
  CommandGroup,
  CommandInput,
  CommandItem,
  CommandList,
} from "./ui/command"
import { Popover, PopoverContent, PopoverTrigger } from "./ui/popover"
import { SidebarMenuButton } from "./ui/sidebar"

const ALL = "All clusters"

interface ClusterSwitcherProps {
  clusters: Cluster[]
  selected?: string
  onSelect: (cluster?: string) => void
}

export function ClusterSwitcher({ clusters, selected, onSelect }: ClusterSwitcherProps) {
  const [open, setOpen] = useState(false)
  const current = clusters.find(({ name }) => name === selected)
  const choose = (name?: string) => {
    onSelect(name)
    setOpen(false)
  }
  return (
    <Popover open={open} onOpenChange={setOpen}>
      <PopoverTrigger asChild>
        <SidebarMenuButton
          variant="outline"
          size="lg"
          role="combobox"
          aria-label="Select cluster"
          aria-expanded={open}
          title={selected ?? ALL}
          disabled={clusters.length < 2}
          className="disabled:opacity-100 group-data-[collapsible=icon]:justify-center"
        >
          <Server />
          <span className="grid min-w-0 flex-1 group-data-[collapsible=icon]:hidden">
            <span className="truncate font-medium">{selected ?? ALL}</span>
            {current && (
              <span className="truncate text-xs text-muted-foreground">{syncLabel(current)}</span>
            )}
          </span>
          {clusters.length > 1 && (
            <ChevronsUpDown className="group-data-[collapsible=icon]:hidden" />
          )}
        </SidebarMenuButton>
      </PopoverTrigger>
      <PopoverContent align="start" className="p-0">
        <Command>
          <CommandInput placeholder="Search clusters" />
          <CommandList>
            <CommandEmpty>No cluster found.</CommandEmpty>
            <CommandGroup>
              {[undefined, ...clusters.map(({ name }) => name)].map((name) => (
                <CommandItem key={name ?? ALL} value={name ?? ALL} onSelect={() => choose(name)}>
                  <Check className={cn(name !== selected && "opacity-0")} />
                  <span className="truncate">{name ?? ALL}</span>
                </CommandItem>
              ))}
            </CommandGroup>
          </CommandList>
        </Command>
      </PopoverContent>
    </Popover>
  )
}

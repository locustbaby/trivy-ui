import type { ReactNode } from "react"
import { cn, PRESSED } from "../lib/utils"
import { ToggleGroup, ToggleGroupItem } from "./ui/toggle-group"

interface FilterGroupProps {
  label: string
  options: { value: string; content: ReactNode }[]
  /** Empty when nothing is filtered out. */
  selected: string[]
  onChange: (selected: string[]) => void
}

/** Narrow screens scroll the filters sideways, so that many of them do not push the list away. */
export function FilterGroup({ label, options, selected, onChange }: FilterGroupProps) {
  return (
    <ToggleGroup
      type="multiple"
      variant="outline"
      aria-label={label}
      className="-m-1 justify-start gap-2 overflow-x-auto p-1 sm:flex-wrap"
      value={selected}
      onValueChange={onChange}
    >
      {options.map(({ value, content }) => (
        <ToggleGroupItem key={value} value={value} className={cn("shrink-0 px-3", PRESSED)}>
          {content}
        </ToggleGroupItem>
      ))}
    </ToggleGroup>
  )
}

import type { Grouping } from "../api/client"
import { ToggleGroup, ToggleGroupItem } from "./ui/toggle-group"

type List = "reports" | Grouping

const LABELS: Record<List, string> = {
  reports: "Reports",
  packages: "Packages",
  // Not the name of the page and of a report type, which can stand beside it.
  vulnerabilities: "CVEs",
  images: "Images",
}

interface ListSwitchProps<T extends List> {
  options: readonly T[]
  value: T
  onChange: (list: T) => void
}

/** Shows the same place as another list. Exactly one is always chosen, unlike a filter. */
export function ListSwitch<T extends List>({ options, value, onChange }: ListSwitchProps<T>) {
  return (
    <ToggleGroup
      type="single"
      size="sm"
      aria-label="List by"
      className="w-fit shrink-0 rounded-md bg-muted p-1"
      value={value}
      onValueChange={(next) => next && onChange(next as T)}
    >
      {options.map((option) => (
        <ToggleGroupItem
          key={option}
          value={option}
          className="h-7 text-muted-foreground data-[state=on]:bg-background data-[state=on]:text-foreground data-[state=on]:shadow-sm"
        >
          {LABELS[option]}
        </ToggleGroupItem>
      ))}
    </ToggleGroup>
  )
}

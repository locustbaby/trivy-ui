import type { Grouping } from "../api/client"
import { ToggleGroup, ToggleGroupItem } from "./ui/toggle-group"

interface GroupingSwitchProps {
  options: readonly Grouping[]
  value: Grouping
  onChange: (grouping: Grouping) => void
}

/** Shows the same findings as another list. Exactly one is always chosen, unlike a filter. */
export function GroupingSwitch({ options, value, onChange }: GroupingSwitchProps) {
  return (
    <ToggleGroup
      type="single"
      size="sm"
      aria-label="List by"
      className="w-fit shrink-0 rounded-md bg-muted p-1"
      value={value}
      onValueChange={(next) => next && onChange(next as Grouping)}
    >
      {options.map((option) => (
        <ToggleGroupItem
          key={option}
          value={option}
          className="h-7 capitalize text-muted-foreground data-[state=on]:bg-background data-[state=on]:text-foreground data-[state=on]:shadow-sm"
        >
          {option}
        </ToggleGroupItem>
      ))}
    </ToggleGroup>
  )
}

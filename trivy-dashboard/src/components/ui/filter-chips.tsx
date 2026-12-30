import type { ReactNode } from "react"
import { cn } from "@/lib/utils"

interface FilterChipsProps {
  label: string
  options: { value: string; content: ReactNode }[]
  /** Empty when nothing is filtered out. */
  selected: string[]
  onChange: (selected: string[]) => void
}

/** Narrow screens scroll the chips sideways, so that many of them do not push the list away. */
export function FilterChips({ label, options, selected, onChange }: FilterChipsProps) {
  const toggle = (value: string) =>
    onChange(
      selected.includes(value) ? selected.filter((item) => item !== value) : [...selected, value],
    )
  return (
    <div
      role="group"
      aria-label={label}
      className="scrollbar-none -m-1 flex gap-2 overflow-x-auto p-1 sm:flex-wrap sm:overflow-visible"
    >
      {options.map(({ value, content }) => {
        const active = selected.includes(value)
        return (
          <button
            key={value}
            type="button"
            aria-pressed={active}
            onClick={() => toggle(value)}
            className={cn(
              "flex h-9 max-w-full shrink-0 items-center gap-2 rounded-xl border bg-card px-3 text-sm font-medium shadow-sm outline-none transition-all hover:border-primary/40 hover:shadow-md focus-visible:ring-2 focus-visible:ring-primary/50",
              active && "border-primary bg-primary/5 ring-1 ring-primary",
              selected.length > 0 && !active && "opacity-60 hover:opacity-100",
            )}
          >
            {content}
          </button>
        )
      })}
    </div>
  )
}

import type { ReportType, TypeBreakdown } from "../api/client"
import { reportTypeStyle } from "../lib/reportTypes"
import { cn } from "../lib/utils"
import { SeverityCounts } from "./ui/severity"
import { TypeIcon } from "./ui/type-icon"

interface TypeFilterProps {
  types: ReportType[]
  /** Absent where totals say nothing about one place, as for all namespaces. */
  stats?: Record<string, TypeBreakdown>
  /** Empty when no type is filtered out. */
  selected: string[]
  onChange: (types: string[]) => void
}

export function TypeFilter({ types, stats, selected, onChange }: TypeFilterProps) {
  const toggle = (name: string) =>
    onChange(
      selected.includes(name) ? selected.filter((type) => type !== name) : [...selected, name],
    )
  return (
    <div role="group" aria-label="Report types" className="flex flex-wrap gap-2">
      {types.map(({ name }) => {
        const active = selected.includes(name)
        return (
          <button
            key={name}
            type="button"
            aria-pressed={active}
            onClick={() => toggle(name)}
            className={cn(
              "flex items-center gap-2 rounded-xl border bg-card py-1.5 pl-1.5 pr-3 text-sm font-medium shadow-sm transition-all hover:border-primary/40 hover:shadow-md",
              active && "border-primary bg-primary/5 ring-1 ring-primary",
              selected.length > 0 && !active && "opacity-60 hover:opacity-100",
            )}
          >
            <TypeIcon type={name} />
            {reportTypeStyle(name).title}
            {stats?.[name] && <SeverityCounts counts={stats[name]} />}
          </button>
        )
      })}
    </div>
  )
}

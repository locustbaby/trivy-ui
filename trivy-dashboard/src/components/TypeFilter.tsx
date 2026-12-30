import type { ReportType, TypeBreakdown } from "../api/client"
import { reportTypeStyle } from "../lib/reportTypes"
import { FilterChips } from "./ui/filter-chips"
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
  return (
    <FilterChips
      label="Report types"
      options={types.map(({ name }) => ({
        value: name,
        content: (
          <>
            <TypeIcon type={name} className="-ml-1.5" />
            <span className="truncate">{reportTypeStyle(name).title}</span>
            {stats?.[name] && <SeverityCounts counts={stats[name]} />}
          </>
        ),
      }))}
      selected={selected}
      onChange={onChange}
    />
  )
}

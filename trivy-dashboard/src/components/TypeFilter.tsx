import type { ReportType, TypeBreakdown } from "../api/client"
import { reportTypeStyle } from "../lib/reportTypes"
import { FilterGroup } from "./FilterGroup"
import { SeverityCounts } from "./Severity"
import { TypeIcon } from "./TypeIcon"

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
    <FilterGroup
      label="Report types"
      options={types.map(({ name }) => ({
        value: name,
        content: (
          <>
            <TypeIcon type={name} />
            {reportTypeStyle(name).title}
            {stats?.[name] && <SeverityCounts counts={stats[name]} />}
          </>
        ),
      }))}
      selected={selected}
      onChange={onChange}
    />
  )
}

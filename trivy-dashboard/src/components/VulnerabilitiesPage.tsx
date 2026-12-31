import { useInfiniteQuery } from "@tanstack/react-query"
import { Wrench } from "lucide-react"
import { api, type Grouping } from "../api/client"
import { queries } from "../lib/queries"
import { SEVERITIES, severityText } from "../lib/severity"
import { useSearchText } from "../lib/useSearchText"
import { GROUPINGS, type useView, type View } from "../lib/useView"
import { cn, PRESSED } from "../lib/utils"
import { FilterGroup } from "./FilterGroup"
import { GroupingSwitch } from "./GroupingSwitch"
import { ListToolbar } from "./ListToolbar"
import { Toggle } from "./ui/toggle"
import { VulnerableTable } from "./VulnerableTable"

interface VulnerabilitiesPageProps {
  view: View
  grouping: Grouping
  onUpdate: ReturnType<typeof useView>["update"]
}

export function VulnerabilitiesPage({ view, grouping, onUpdate }: VulnerabilitiesPageProps) {
  const { cluster, severities, fixableOnly } = view
  const [search, setSearch] = useSearchText(view.search, onUpdate)
  const query = { cluster, search: view.search, severities, fixableOnly }
  const counts = useInfiniteQuery(queries.vulnerable(grouping, query)).data?.pages[0].severities

  return (
    <>
      <GroupingSwitch
        options={GROUPINGS}
        value={grouping}
        onChange={(next) => onUpdate({ grouping: next })}
      />
      <ListToolbar
        label="vulnerabilities"
        search={search}
        onSearch={setSearch}
        csvUrl={api.vulnerableCsvUrl(grouping, query)}
      >
        <FilterGroup
          label="Severities"
          options={SEVERITIES.filter(
            (severity) => counts?.[severity] || severities.includes(severity),
          ).map((severity) => ({
            value: severity,
            content: (
              <>
                <span className="capitalize">{severity}</span>
                <span className={cn("text-xs tabular-nums", severityText(severity))}>
                  {counts?.[severity].toLocaleString()}
                </span>
              </>
            ),
          }))}
          selected={severities}
          onChange={(selected) => onUpdate({ severities: selected })}
        />
        <Toggle
          variant="outline"
          className={PRESSED}
          pressed={fixableOnly}
          onPressedChange={(pressed) => onUpdate({ fixableOnly: pressed })}
        >
          <Wrench />
          Fixable
        </Toggle>
      </ListToolbar>
      <VulnerableTable
        key={grouping}
        grouping={grouping}
        query={query}
        onSelect={(focus) => onUpdate({ focus })}
      />
    </>
  )
}

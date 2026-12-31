import { keepPreviousData, useQuery } from "@tanstack/react-query"
import { TriangleAlert } from "lucide-react"
import type { ReportType } from "../api/client"
import { queries } from "../lib/queries"
import { useSearchText } from "../lib/useSearchText"
import {
  ALL_NAMESPACES,
  isClusterLevel,
  isNamed,
  NAMESPACE_GROUPINGS,
  type useView,
  type View,
} from "../lib/useView"
import { PRESSED } from "../lib/utils"
import { ListSwitch } from "./ListSwitch"
import { ReportsList } from "./ReportsList"
import { TypeFilter } from "./TypeFilter"
import { SearchInput } from "./SearchInput"
import { EmptyState, LoadingState } from "./States"
import { Toggle } from "./ui/toggle"
import { VulnerableList } from "./VulnerableList"

interface NamespacePageProps {
  cluster: string
  namespaces: string[]
  view: View
  reportTypes: ReportType[]
  loading: boolean
  onUpdate: ReturnType<typeof useView>["update"]
}

function NamespaceReports({
  cluster,
  namespaces,
  view,
  reportTypes,
  loading,
  onUpdate,
}: NamespacePageProps) {
  const everywhere = namespaces[0] === ALL_NAMESPACES
  const [search, setSearch] = useSearchText(view.search, onUpdate)

  // The types of the last place stay until those of the next one are known.
  const stats = useQuery({
    ...queries.overview(cluster, everywhere ? undefined : namespaces),
    placeholderData: keepPreviousData,
  })

  // The operator installs every report type, also those whose scan is turned off.
  const reported = stats.data?.scan_types_breakdown
  const usedTypes = reportTypes.filter(({ name }) =>
    reported ? reported[name] || view.types.includes(name) : stats.isError,
  )
  const knownTypes = reportTypes.map((type) => type.name)
  const selectedTypes = view.types.filter((type) => knownTypes.includes(type))
  const shownTypes = selectedTypes.length > 0 ? selectedTypes : knownTypes

  if (loading) return <LoadingState />

  return (
    <>
      <div className="flex flex-col gap-2 sm:flex-row sm:flex-wrap sm:justify-between">
        <TypeFilter
          types={usedTypes}
          stats={everywhere || stats.isPlaceholderData ? undefined : reported}
          selected={selectedTypes}
          onChange={(types) => onUpdate({ types })}
        />
        <div className="flex gap-2">
          <SearchInput
            label="Search reports"
            value={search}
            onChange={setSearch}
            className="flex-1 sm:w-64 sm:flex-none"
          />
          <Toggle
            variant="outline"
            className={PRESSED}
            pressed={view.issuesOnly}
            onPressedChange={(issuesOnly) => onUpdate({ issuesOnly })}
          >
            <TriangleAlert />
            Issues only
          </Toggle>
        </div>
      </div>

      {shownTypes.length === 0 ? (
        <EmptyState>No report types found</EmptyState>
      ) : (
        <ReportsList
          query={{
            cluster,
            types: shownTypes,
            namespaces: everywhere || isClusterLevel(namespaces) ? undefined : namespaces,
            search: view.search,
            issuesOnly: view.issuesOnly,
            sort: view.sort,
          }}
          onSort={(sort) => onUpdate({ sort })}
          showNamespace={everywhere || namespaces.length > 1}
          onSelectReport={(report) => onUpdate({ report })}
        />
      )}
    </>
  )
}

/** The reports of a place. Chosen namespaces also list what to upgrade and the vulnerabilities themselves. */
export function NamespacePage(props: NamespacePageProps) {
  const { namespaces, view, onUpdate } = props
  return (
    <>
      {isNamed(namespaces) && (
        <ListSwitch
          options={["reports", ...NAMESPACE_GROUPINGS]}
          value={view.grouping ?? "reports"}
          onChange={(list) => {
            const grouping = list === "reports" ? undefined : list
            // The search of reports covers other fields than that of vulnerabilities.
            const search = grouping && view.grouping ? view.search : ""
            onUpdate({ grouping, search })
          }}
        />
      )}
      {view.grouping ? (
        <VulnerableList view={view} grouping={view.grouping} onUpdate={onUpdate} />
      ) : (
        <NamespaceReports {...props} />
      )}
    </>
  )
}

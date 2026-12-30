import { useEffect, useState } from "react"
import { keepPreviousData, useQuery } from "@tanstack/react-query"
import { TriangleAlert } from "lucide-react"
import { CLUSTER_SCOPED_NAMESPACE, type ReportType } from "../api/client"
import { queries } from "../lib/queries"
import { ALL_NAMESPACES, type useView, type View } from "../lib/useView"
import { PRESSED } from "../lib/utils"
import { ReportsList } from "./ReportsList"
import { TypeFilter } from "./TypeFilter"
import { SearchInput } from "./SearchInput"
import { EmptyState, LoadingState } from "./States"
import { Toggle } from "./ui/toggle"

const SEARCH_DELAY = 300

interface NamespacePageProps {
  cluster: string
  namespaces: string[]
  view: View
  reportTypes: ReportType[]
  loading: boolean
  onUpdate: ReturnType<typeof useView>["update"]
}

export function NamespacePage({
  cluster,
  namespaces,
  view,
  reportTypes,
  loading,
  onUpdate,
}: NamespacePageProps) {
  const clusterLevel = namespaces[0] === CLUSTER_SCOPED_NAMESPACE
  const everywhere = namespaces[0] === ALL_NAMESPACES
  const [typed, setTyped] = useState({ search: view.search, from: view.search })
  // Text from the URL wins after navigation, such as the back button.
  const search = typed.from === view.search ? typed.search : view.search
  const setSearch = (value: string) => setTyped({ search: value, from: view.search })

  // The types of the last place stay until those of the next one are known.
  const stats = useQuery({
    ...queries.overview(cluster, everywhere ? undefined : namespaces),
    placeholderData: keepPreviousData,
  })

  useEffect(() => {
    if (search === view.search) return
    const timer = window.setTimeout(() => onUpdate({ search }, { replace: true }), SEARCH_DELAY)
    return () => window.clearTimeout(timer)
  }, [search, view.search, onUpdate])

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
            namespaces: everywhere || clusterLevel ? undefined : namespaces,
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

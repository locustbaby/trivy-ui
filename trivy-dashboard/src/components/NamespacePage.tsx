import { useCallback, useEffect, useState, type ReactNode } from "react"
import { AlertTriangle, Search, X } from "lucide-react"
import { api, CLUSTER_SCOPED_NAMESPACE, type ClusterOverview, type ReportType } from "../api/client"
import { usePolling } from "../lib/usePolling"
import { ALL_NAMESPACES, type useView, type View } from "../lib/useView"
import { cn } from "../lib/utils"
import { ReportsList } from "./ReportsList"
import { TypeFilter } from "./TypeFilter"
import { Button } from "./ui/button"
import { PageHeader } from "./ui/page-header"
import { EmptyState, LoadingState } from "./ui/state"

const SEARCH_DELAY = 300

interface NamespacePageProps {
  cluster: string
  namespaces: string[]
  view: View
  notice: ReactNode
  reportTypes: ReportType[]
  loading: boolean
  onUpdate: ReturnType<typeof useView>["update"]
}

function pageTitle(namespaces: string[]): string {
  if (namespaces[0] === ALL_NAMESPACES) return "All namespaces"
  if (namespaces[0] === CLUSTER_SCOPED_NAMESPACE) return "Cluster level"
  return namespaces.join(", ")
}

export function NamespacePage({
  cluster,
  namespaces,
  view,
  notice,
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

  const place = namespaces.join(",")
  const stats = usePolling<ClusterOverview>(
    `stats:${cluster}:${place}`,
    useCallback(
      (signal: AbortSignal) =>
        api.getOverview(cluster, everywhere ? undefined : place.split(","), signal),
      [cluster, place, everywhere],
    ),
  )

  useEffect(() => {
    if (search === view.search) return
    const timer = window.setTimeout(() => onUpdate({ search }, { replace: true }), SEARCH_DELAY)
    return () => window.clearTimeout(timer)
  }, [search, view.search, onUpdate])

  // The operator installs every report type, also those whose scan is turned off.
  // The types of the last place stay until those of the next one are known.
  const [latest, setLatest] = useState(stats.data)
  if (stats.data && stats.data !== latest) setLatest(stats.data)
  const breakdown = stats.data?.scan_types_breakdown
  const reported = (stats.data ?? latest)?.scan_types_breakdown
  const usedTypes = reportTypes.filter(({ name }) =>
    reported ? reported[name] || view.types.includes(name) : stats.error !== undefined,
  )
  const knownTypes = reportTypes.map((type) => type.name)
  const selectedTypes = view.types.filter((type) => knownTypes.includes(type))
  const shownTypes = selectedTypes.length > 0 ? selectedTypes : knownTypes

  if (loading) return <LoadingState />

  return (
    <>
      <PageHeader title={pageTitle(namespaces)}>
        <div className="flex w-full items-center gap-2 sm:w-auto">
          {notice}
          <div className="relative flex-1 sm:w-64">
            <Search className="absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-muted-foreground" />
            <input
              type="text"
              aria-label="Search reports"
              className="h-9 w-full rounded-xl border bg-card px-9 text-sm shadow-sm outline-none transition-shadow focus:ring-2 focus:ring-primary/50"
              placeholder="Search"
              value={search}
              onChange={(event) => setSearch(event.target.value)}
            />
            {search && (
              <button
                type="button"
                onClick={() => setSearch("")}
                className="absolute right-3 top-1/2 -translate-y-1/2 text-muted-foreground hover:text-foreground"
                aria-label="Clear search"
              >
                <X className="h-4 w-4" />
              </button>
            )}
          </div>
          <Button
            variant="outline"
            size="sm"
            aria-pressed={view.issuesOnly}
            onClick={() => onUpdate({ issuesOnly: !view.issuesOnly })}
            className={cn(
              "gap-2 rounded-xl bg-card shadow-sm",
              view.issuesOnly &&
                "border-amber-500/40 bg-amber-500/10 text-amber-700 hover:bg-amber-500/20 dark:text-amber-400",
            )}
          >
            <AlertTriangle
              className={cn(
                "h-4 w-4",
                view.issuesOnly ? "text-amber-500" : "text-muted-foreground",
              )}
            />
            Issues only
          </Button>
        </div>
      </PageHeader>

      <TypeFilter
        types={usedTypes}
        stats={everywhere ? undefined : breakdown}
        selected={selectedTypes}
        onChange={(types) => onUpdate({ types })}
      />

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
          }}
          showNamespace={everywhere || namespaces.length > 1}
          onSelectReport={(report) => onUpdate({ report })}
        />
      )}
    </>
  )
}

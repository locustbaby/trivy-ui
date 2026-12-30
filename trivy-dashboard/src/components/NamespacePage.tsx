import { useCallback, useEffect, useState, type ReactNode } from "react"
import { AlertTriangle, Search, Shield, X } from "lucide-react"
import { api, CLUSTER_SCOPED_NAMESPACE, type ReportType, type TypeBreakdown } from "../api/client"
import { reportTypeStyle } from "../lib/reportTypes"
import { usePolling } from "../lib/usePolling"
import { ALL_NAMESPACES, type useView, type View } from "../lib/useView"
import { cn } from "../lib/utils"
import { ReportsList } from "./ReportsList"
import { TypeCard } from "./TypeCard"
import { Button } from "./ui/button"
import { MultiCombobox } from "./ui/multi-combobox"
import { PageHeader } from "./ui/page-header"
import { EmptyState, LoadingState } from "./ui/state"

const SEARCH_DELAY = 300
const ALL = "all"
const NO_REPORTS: TypeBreakdown = {
  scanned: 0,
  failed: 0,
  critical: 0,
  high: 0,
  medium: 0,
  low: 0,
}

interface NamespacePageProps {
  cluster: string
  namespaces: string[]
  allNamespaces: string[]
  view: View
  actions: ReactNode
  reportTypes: ReportType[]
  loading: boolean
  onUpdate: ReturnType<typeof useView>["update"]
}

function pageTitle(namespaces: string[]): string {
  if (namespaces[0] === ALL_NAMESPACES) return "All namespaces"
  if (namespaces[0] === CLUSTER_SCOPED_NAMESPACE) return "Cluster level"
  return namespaces.length === 1 ? namespaces[0] : `${namespaces.length} namespaces`
}

function filterOptions(allLabel: string, options: { value: string; label: string }[]) {
  return [{ value: ALL, label: allLabel }, ...options]
}

/** The MultiCombobox marks "everything" with one value; an empty choice means the same. */
const chosen = (values: string[]) => values.filter((value) => value !== ALL)

export function NamespacePage({
  cluster,
  namespaces,
  allNamespaces,
  view,
  actions,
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
  const stats = usePolling(
    `stats:${cluster}:${place}`,
    useCallback(
      (signal: AbortSignal) => {
        const selected = place === ALL_NAMESPACES ? undefined : place.split(",")
        return api.getOverview(cluster, selected, signal)
      },
      [cluster, place],
    ),
  )

  useEffect(() => {
    if (search === view.search) return
    const timer = window.setTimeout(() => onUpdate({ search }, { replace: true }), SEARCH_DELAY)
    return () => window.clearTimeout(timer)
  }, [search, view.search, onUpdate])

  const knownTypes = reportTypes.map((type) => type.name)
  const selectedTypes = view.types.filter((type) => knownTypes.includes(type))
  const shownTypes = selectedTypes.length > 0 ? selectedTypes : knownTypes

  const toggleType = (type: string) => {
    const isOnly = selectedTypes.length === 1 && selectedTypes[0] === type
    onUpdate({ types: isOnly ? [] : [type] })
  }

  if (loading) return <LoadingState />

  return (
    <>
      <PageHeader title={pageTitle(namespaces)} detail={cluster}>
        {actions}
      </PageHeader>
      <div className="grid grid-cols-[repeat(auto-fill,minmax(165px,1fr))] gap-3">
        {reportTypes.map((type) => (
          <TypeCard
            key={type.name}
            type={type.name}
            stats={stats.data && (stats.data.scan_types_breakdown[type.name] ?? NO_REPORTS)}
            selected={selectedTypes.includes(type.name)}
            onClick={() => toggleType(type.name)}
          />
        ))}
      </div>

      <div className="flex flex-col gap-3 lg:flex-row lg:items-start">
        <MultiCombobox
          className="lg:w-72"
          placeholder="All types"
          options={filterOptions(
            "All types",
            reportTypes.map((type) => ({
              value: type.name,
              label: reportTypeStyle(type.name).title,
            })),
          )}
          value={selectedTypes.length > 0 ? selectedTypes : [ALL]}
          onValueChange={(values) => onUpdate({ types: chosen(values) })}
        />
        {!clusterLevel && (
          <MultiCombobox
            className="lg:w-72"
            placeholder="All namespaces"
            options={filterOptions(
              "All namespaces",
              allNamespaces.map((name) => ({ value: name, label: name })),
            )}
            value={everywhere ? [ALL] : namespaces}
            onValueChange={(values) => {
              const names = chosen(values)
              onUpdate({ namespaces: names.length > 0 ? names : [ALL_NAMESPACES] })
            }}
          />
        )}
        <div className="relative flex-1">
          <Search className="absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-muted-foreground" />
          <input
            type="text"
            aria-label="Search reports"
            className="h-10 w-full rounded-md border bg-background pl-10 pr-10 text-sm outline-none transition-shadow focus:ring-2 focus:ring-primary/50"
            placeholder="Search by name, namespace, image..."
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
          aria-pressed={view.issuesOnly}
          onClick={() => onUpdate({ issuesOnly: !view.issuesOnly })}
          className={cn(
            "gap-2",
            view.issuesOnly &&
              "border-amber-500/30 bg-amber-500/10 text-amber-700 hover:bg-amber-500/20 dark:text-amber-400",
          )}
        >
          {view.issuesOnly ? (
            <AlertTriangle className="h-4 w-4 text-amber-500" />
          ) : (
            <Shield className="h-4 w-4 text-muted-foreground" />
          )}
          Issues only
        </Button>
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
          }}
          showType={shownTypes.length > 1}
          showNamespace={!clusterLevel && (everywhere || namespaces.length > 1)}
          onSelectReport={(report) => onUpdate({ report })}
        />
      )}
    </>
  )
}

import { Suspense, useEffect, useMemo, useRef } from "react"
import { useQuery } from "@tanstack/react-query"
import { AlertTriangle } from "lucide-react"
import { CLUSTER_SCOPED_NAMESPACE, type AuthMe } from "../api/client"
import { sortReportTypes } from "../lib/reportTypes"
import { lazyWithReload } from "../lib/lazyWithReload"
import { queries } from "../lib/queries"
import { ALL_NAMESPACES, reportLink, useView, type View } from "../lib/useView"
import { CustomErrorPage } from "./CustomErrorPage"
import { NamespacePage } from "./NamespacePage"
import { Sidebar } from "./Sidebar"
import { UserMenu } from "./UserMenu"
import { ErrorState, LoadingState } from "./ui/state"

const ReportDetails = lazyWithReload(() =>
  import("./ReportDetails").then((module) => ({ default: module.ReportDetails })),
)
const OverviewDashboard = lazyWithReload(() =>
  import("./OverviewDashboard").then((module) => ({ default: module.OverviewDashboard })),
)
const GlobalHub = lazyWithReload(() =>
  import("./GlobalHub").then((module) => ({ default: module.GlobalHub })),
)

const isClusterLevel = (namespaces?: string[]) => namespaces?.[0] === CLUSTER_SCOPED_NAMESPACE

interface DashboardProps {
  user?: AuthMe
  onLogout: () => void
}

export function Dashboard({ user, onLogout }: DashboardProps) {
  const { view, update } = useView()
  const { cluster, namespaces: selectedNamespaces } = view

  const clusters = useQuery(queries.clusters())
  const types = useQuery(queries.types(cluster))
  const overview = useQuery(queries.overview(cluster))
  const namespaces = useQuery(queries.namespaces(cluster))
  const reportTypes = useMemo(() => sortReportTypes(types.data ?? []), [types.data])
  const namespaceNames = useMemo(
    () => (namespaces.data ?? []).map((namespace) => namespace.name).sort(),
    [namespaces.data],
  )

  const onlyCluster = clusters.data?.length === 1 ? clusters.data[0].name : undefined
  useEffect(() => {
    if (!cluster && onlyCluster) update({ cluster: onlyCluster }, { replace: true })
  }, [cluster, onlyCluster, update])

  const main = useRef<HTMLElement>(null)
  const page = [cluster, selectedNamespaces, view.types].join("|")
  useEffect(() => {
    main.current?.scrollTo(0, 0)
  }, [page])

  const selectCluster = (name?: string) =>
    update({ cluster: name, namespaces: undefined, types: [], search: "", report: null })

  // The selected types stay when moving between namespaces. Cluster-level
  // reports have types of their own.
  const openPage = (target: Partial<Pick<View, "namespaces" | "types">>) => {
    const sameLevel =
      selectedNamespaces !== undefined &&
      target.namespaces !== undefined &&
      isClusterLevel(selectedNamespaces) === isClusterLevel(target.namespaces)
    update({
      namespaces: target.namespaces,
      types: target.types ?? (sameLevel ? view.types : []),
      search: "",
      report: null,
    })
  }

  if (!clusters.data) {
    return clusters.error ? (
      <CustomErrorPage>
        <ErrorState message={clusters.error.message} onRetry={() => void clusters.refetch()} />
      </CustomErrorPage>
    ) : (
      <LoadingState label="Loading Trivy Dashboard..." />
    )
  }

  const userMenu = user?.username && <UserMenu user={user} onLogout={onLogout} />

  if (!cluster) {
    return (
      <Suspense fallback={<LoadingState />}>
        <GlobalHub clusters={clusters.data} onSelectCluster={selectCluster} userMenu={userMenu} />
      </Suspense>
    )
  }

  const stale = [clusters, types, namespaces, overview].find((source) => source.error)

  const notice = stale && (
    <button
      type="button"
      onClick={() => void stale.refetch()}
      className="inline-flex items-center gap-1.5 rounded-lg border border-amber-500/40 bg-amber-500/10 px-2.5 py-1.5 text-xs font-medium text-amber-700 transition-colors hover:bg-amber-500/20 dark:text-amber-300"
    >
      <AlertTriangle className="h-3.5 w-3.5" />
      Data may be outdated. Retry
    </button>
  )

  return (
    <div className="flex h-screen overflow-hidden">
      <Sidebar
        clusters={clusters.data}
        namespaces={namespaceNames}
        hasClusterLevel={reportTypes.some((type) => !type.namespaced)}
        risks={overview.data?.vulnerable_namespaces ?? []}
        selectedCluster={cluster}
        selectedNamespaces={selectedNamespaces}
        userMenu={userMenu}
        onSelectCluster={selectCluster}
        onSelectNamespaces={(target) => openPage({ namespaces: target })}
      />
      <main
        ref={main}
        className="scrollbar-thin flex-1 overflow-y-auto bg-gradient-to-br from-background via-background to-muted/30 p-4 pt-16 md:p-6"
      >
        <div className="mx-auto flex max-w-7xl flex-col gap-5">
          {selectedNamespaces ? (
            <NamespacePage
              key={cluster}
              cluster={cluster}
              namespaces={selectedNamespaces}
              view={view}
              notice={notice}
              reportTypes={reportTypes.filter(
                (type) => type.namespaced !== isClusterLevel(selectedNamespaces),
              )}
              loading={!types.data}
              onUpdate={update}
            />
          ) : (
            <Suspense fallback={<LoadingState />}>
              <OverviewDashboard
                cluster={cluster}
                reportTypes={reportTypes}
                overview={overview.data}
                notice={notice}
                error={overview.error?.message}
                onRetry={() => void overview.refetch()}
                onSelectNamespace={(name) =>
                  openPage({ namespaces: [name || CLUSTER_SCOPED_NAMESPACE] })
                }
                onSelectType={(type) =>
                  openPage({
                    namespaces: [type.namespaced ? ALL_NAMESPACES : CLUSTER_SCOPED_NAMESPACE],
                    types: [type.name],
                  })
                }
                onSelectReport={(report) => update({ report })}
              />
            </Suspense>
          )}
        </div>
      </main>
      {view.report && (
        <Suspense fallback={null}>
          <ReportDetails
            key={reportLink(view.report)}
            typeName={view.report.type}
            reportName={view.report.name}
            cluster={view.report.cluster}
            namespace={view.report.namespace}
            isSingleClusterMode={clusters.data.length <= 1}
            onClose={() => update({ report: null })}
            shareUrl={window.location.href}
          />
        </Suspense>
      )}
    </div>
  )
}

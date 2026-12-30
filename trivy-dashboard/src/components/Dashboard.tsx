import { Suspense, useEffect, useMemo } from "react"
import { useQuery } from "@tanstack/react-query"
import { TriangleAlert } from "lucide-react"
import { CLUSTER_SCOPED_NAMESPACE, type AuthMe } from "../api/client"
import { sortReportTypes } from "../lib/reportTypes"
import { lazyWithReload } from "../lib/lazyWithReload"
import { queries } from "../lib/queries"
import { ALL_NAMESPACES, reportLink, useView, type Page, type View } from "../lib/useView"
import { AppSidebar } from "./AppSidebar"
import { CustomErrorPage } from "./CustomErrorPage"
import { NamespacePage } from "./NamespacePage"
import { PageHeader } from "./PageHeader"
import { ErrorState, LoadingState } from "./States"
import { Button } from "./ui/button"
import { SidebarInset, SidebarProvider } from "./ui/sidebar"

const ReportDetails = lazyWithReload(() =>
  import("./ReportDetails").then((module) => ({ default: module.ReportDetails })),
)
const OverviewDashboard = lazyWithReload(() =>
  import("./OverviewDashboard").then((module) => ({ default: module.OverviewDashboard })),
)
const FleetOverview = lazyWithReload(() =>
  import("./FleetOverview").then((module) => ({ default: module.FleetOverview })),
)

const VulnerabilitiesPage = lazyWithReload(() =>
  import("./VulnerabilitiesPage").then((module) => ({ default: module.VulnerabilitiesPage })),
)
const VulnerabilityDetails = lazyWithReload(() =>
  import("./VulnerabilityDetails").then((module) => ({ default: module.VulnerabilityDetails })),
)
const ImagesPage = lazyWithReload(() =>
  import("./ImagesPage").then((module) => ({ default: module.ImagesPage })),
)

const PAGE_TITLES: Record<Page, string> = { vulnerabilities: "Vulnerabilities", images: "Images" }

const isClusterLevel = (namespaces?: string[]) => namespaces?.[0] === CLUSTER_SCOPED_NAMESPACE

function pageTitle({ cluster, page, namespaces }: View, onlyCluster?: string): string {
  if (page) return PAGE_TITLES[page]
  if (!cluster) return "All clusters"
  if (!namespaces) return onlyCluster ? "Overview" : cluster
  if (namespaces[0] === ALL_NAMESPACES) return "All namespaces"
  if (isClusterLevel(namespaces)) return "Cluster level"
  return namespaces.length > 3 ? `${namespaces.length} namespaces` : namespaces.join(", ")
}

/** A new page starts without the filters of the last one. */
const START = {
  page: undefined,
  namespaces: undefined,
  types: [],
  search: "",
  severities: [],
  fixableOnly: false,
  report: null,
  vulnerability: undefined,
}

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

  const { by, ascending } = view.sort
  const page = [
    cluster,
    view.page,
    selectedNamespaces,
    view.types,
    view.severities,
    by,
    ascending,
  ].join("|")
  useEffect(() => {
    window.scrollTo(0, 0)
  }, [page])

  const openVulnerabilities = (severity: string) =>
    update({ ...START, page: "vulnerabilities", severities: [severity] })

  const selectCluster = (name?: string) => update({ ...START, cluster: name })

  // The selected types stay when moving between namespaces. Cluster-level
  // reports have types of their own.
  const openPage = (target: Partial<Pick<View, "namespaces" | "types">>) => {
    const sameLevel =
      selectedNamespaces !== undefined &&
      target.namespaces !== undefined &&
      isClusterLevel(selectedNamespaces) === isClusterLevel(target.namespaces)
    update({
      ...START,
      namespaces: target.namespaces,
      types: target.types ?? (sameLevel ? view.types : []),
    })
  }

  if (!clusters.data) {
    return (
      <div className="p-6">
        {clusters.error ? (
          <CustomErrorPage>
            <ErrorState message={clusters.error.message} onRetry={() => void clusters.refetch()} />
          </CustomErrorPage>
        ) : (
          <LoadingState />
        )}
      </div>
    )
  }

  const stale = [clusters, types, namespaces, overview].find((source) => source.error)

  return (
    <SidebarProvider>
      <AppSidebar
        clusters={clusters.data}
        namespaces={namespaceNames}
        hasClusterLevel={reportTypes.some((type) => !type.namespaced)}
        risks={overview.data?.vulnerable_namespaces ?? []}
        selectedCluster={cluster}
        selectedNamespaces={selectedNamespaces}
        selectedPage={view.page}
        user={user}
        onLogout={onLogout}
        onSelectCluster={selectCluster}
        onSelectNamespaces={(target) => openPage({ namespaces: target })}
        onSelectPage={(target) => update({ ...START, page: target })}
      />
      <SidebarInset className="min-w-0">
        <PageHeader title={pageTitle(view, onlyCluster)}>
          {stale && (
            <Button variant="outline" size="sm" onClick={() => void stale.refetch()}>
              <TriangleAlert />
              Outdated, retry
            </Button>
          )}
        </PageHeader>
        <div className="mx-auto flex w-full max-w-screen-2xl flex-col gap-4 p-4 md:p-6">
          <Suspense fallback={<LoadingState />}>
            {view.page === "vulnerabilities" ? (
              <VulnerabilitiesPage view={view} onUpdate={update} />
            ) : view.page === "images" ? (
              <ImagesPage view={view} onUpdate={update} />
            ) : !cluster ? (
              <FleetOverview
                clusters={clusters.data}
                onSelectCluster={selectCluster}
                onSelectVulnerabilities={openVulnerabilities}
              />
            ) : selectedNamespaces ? (
              <NamespacePage
                key={cluster}
                cluster={cluster}
                namespaces={selectedNamespaces}
                view={view}
                reportTypes={reportTypes.filter(
                  (type) => type.namespaced !== isClusterLevel(selectedNamespaces),
                )}
                loading={!types.data}
                onUpdate={update}
              />
            ) : (
              <OverviewDashboard
                cluster={cluster}
                reportTypes={reportTypes}
                overview={overview.data}
                error={overview.error?.message}
                onRetry={() => void overview.refetch()}
                onSelectVulnerabilities={openVulnerabilities}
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
            )}
          </Suspense>
        </div>
      </SidebarInset>
      {view.vulnerability && !view.report && (
        <Suspense fallback={null}>
          <VulnerabilityDetails
            id={view.vulnerability}
            cluster={cluster}
            onClose={() => update({ vulnerability: undefined })}
            onSelectReport={(report) => update({ report })}
          />
        </Suspense>
      )}
      {view.report && (
        <Suspense fallback={null}>
          <ReportDetails
            key={reportLink(view.report)}
            typeName={view.report.type}
            reportName={view.report.name}
            cluster={view.report.cluster}
            namespace={view.report.namespace}
            isSingleClusterMode={clusters.data.length <= 1}
            byImage={view.page !== undefined}
            search={view.vulnerability}
            onClose={() => update({ report: null })}
            shareUrl={window.location.href}
          />
        </Suspense>
      )}
    </SidebarProvider>
  )
}

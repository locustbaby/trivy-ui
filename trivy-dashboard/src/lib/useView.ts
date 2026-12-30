import { useCallback, useMemo } from "react"
import { useSearchParams } from "react-router-dom"
import { CLUSTER_SCOPED_NAMESPACE, SORT_KEYS, type ReportRef, type ReportSort } from "../api/client"

export const ALL_NAMESPACES = "*"

/** The pages that list something other than reports. */
const PAGES = ["vulnerabilities", "images"] as const
export type Page = (typeof PAGES)[number]

/** The page is described by the URL alone, so every view can be shared as a link. */
export interface View {
  cluster?: string
  page?: Page
  /** Absent on the overview, ["*"] for all namespaces, ["_"] for cluster-level reports. */
  namespaces?: string[]
  /** Empty when all types are shown together. */
  types: string[]
  search: string
  issuesOnly: boolean
  sort: ReportSort
  report?: ReportRef
  severities: string[]
  fixableOnly: boolean
  /** The ID of the open vulnerability. */
  vulnerability?: string
}

const DEFAULT_SORT: ReportSort = { by: "critical", ascending: false }

type ViewUpdate = Partial<Omit<View, "report">> & { report?: ReportRef | null }

const split = (value: string | null) => value?.split(",").filter(Boolean) ?? []

function readView(params: URLSearchParams): View {
  const cluster = params.get("cluster") ?? undefined
  const reportName = params.get("report")
  const types = split(params.get("type"))
  // Links made before namespaces became the main view have a type without a
  // namespace, and no separate type for the open report.
  const reportType = params.get("reportType") ?? types[0]
  let namespaces = split(params.get("namespace"))
  if (namespaces.length === 0 && types.length > 0) {
    namespaces = [types[0].startsWith("cluster") ? CLUSTER_SCOPED_NAMESPACE : ALL_NAMESPACES]
  }
  // Only a page across all clusters names the cluster of the report.
  const reportCluster = params.get("reportCluster") ?? cluster
  const reportNamespace = params.get("reportNamespace") ?? namespaces[0] ?? ""
  return {
    cluster,
    page: PAGES.find((page) => page === params.get("view")),
    severities: split(params.get("severity")),
    fixableOnly: params.get("fixable") === "true",
    vulnerability: params.get("vulnerability") ?? undefined,
    namespaces: namespaces.length > 0 ? namespaces : undefined,
    types,
    search: params.get("search") ?? "",
    issuesOnly: params.get("showAll") === "false",
    sort: {
      by: SORT_KEYS.find((key) => key === params.get("sort")) ?? DEFAULT_SORT.by,
      ascending: params.get("order") === "asc",
    },
    report:
      reportCluster && reportName && reportType
        ? {
            cluster: reportCluster,
            type: reportType,
            namespace: reportNamespace === CLUSTER_SCOPED_NAMESPACE ? "" : reportNamespace,
            name: reportName,
          }
        : undefined,
  }
}

function writeView(view: View): URLSearchParams {
  const params = new URLSearchParams()
  const set = (key: string, value: string | undefined) => value && params.set(key, value)
  set("cluster", view.cluster)
  set("view", view.page)
  set("namespace", view.namespaces?.join(","))
  set("type", view.types.join(","))
  set("search", view.search)
  set("severity", view.severities.join(","))
  set("fixable", view.fixableOnly ? "true" : undefined)
  set("vulnerability", view.vulnerability)
  set("showAll", view.issuesOnly ? "false" : undefined)
  set("sort", view.sort.by === DEFAULT_SORT.by ? undefined : view.sort.by)
  set("order", view.sort.ascending ? "asc" : undefined)
  if (view.report) {
    set("reportCluster", view.report.cluster === view.cluster ? undefined : view.report.cluster)
    set("reportType", view.report.type)
    set("reportNamespace", view.report.namespace || CLUSTER_SCOPED_NAMESPACE)
    set("report", view.report.name)
  }
  return params
}

export function reportLink(report: ReportRef): string {
  const url = new URL(window.location.href)
  url.search = writeView({
    cluster: report.cluster,
    namespaces: [report.namespace || CLUSTER_SCOPED_NAMESPACE],
    types: [],
    search: "",
    issuesOnly: false,
    sort: DEFAULT_SORT,
    severities: [],
    fixableOnly: false,
    report,
  }).toString()
  return url.toString()
}

export function useView() {
  const [params, setParams] = useSearchParams()
  const view = useMemo(() => readView(params), [params])

  const update = useCallback(
    (change: ViewUpdate, options?: { replace?: boolean }) => {
      setParams((current) => {
        const { report, ...rest } = change
        const next = { ...readView(current), ...rest }
        return writeView(report === undefined ? next : { ...next, report: report ?? undefined })
      }, options)
    },
    [setParams],
  )
  return { view, update }
}

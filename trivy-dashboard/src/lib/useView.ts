import { useCallback, useMemo } from "react"
import { useSearchParams } from "react-router-dom"
import {
  CLUSTER_SCOPED_NAMESPACE,
  SORT_KEYS,
  type Focus,
  type Grouping,
  type ReportRef,
  type ReportSort,
} from "../api/client"

export const ALL_NAMESPACES = "*"

/** The lists of the page of vulnerabilities. A package comes first: upgrading one can remove many vulnerabilities. */
export const GROUPINGS: readonly Grouping[] = ["packages", "vulnerabilities", "images"]
/** Within a namespace, the reports already name the images. */
export const NAMESPACE_GROUPINGS: readonly Grouping[] = ["packages", "vulnerabilities"]

export const isClusterLevel = (namespaces?: string[]) =>
  namespaces?.[0] === CLUSTER_SCOPED_NAMESPACE

/** Whether namespaces are chosen by name, not all of them or the cluster level. */
export const isNamed = (namespaces?: string[]) =>
  namespaces !== undefined && namespaces[0] !== ALL_NAMESPACES && !isClusterLevel(namespaces)

/** The page is described by the URL alone, so every view can be shared as a link. */
export interface View {
  cluster?: string
  /** The list of vulnerabilities, of the chosen namespaces or on a page of its own. Absent on other pages. */
  grouping?: Grouping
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
  /** The open vulnerability, package or image. */
  focus?: Focus
}

const DEFAULT_SORT: ReportSort = { by: "critical", ascending: false }

type ViewUpdate = Partial<Omit<View, "report">> & { report?: ReportRef | null }

const split = (value: string | null) => value?.split(",").filter(Boolean) ?? []

const FOCUS_KEYS = ["vulnerability", "package", "packageType", "image"] as const

function readFocus(params: URLSearchParams): Focus | undefined {
  const focus: Focus = {}
  for (const key of FOCUS_KEYS) focus[key] = params.get(key) ?? undefined
  return focus.vulnerability || focus.package || focus.image ? focus : undefined
}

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
  const groupings =
    namespaces.length === 0 ? GROUPINGS : isNamed(namespaces) ? NAMESPACE_GROUPINGS : []
  return {
    cluster,
    grouping: groupings.find((grouping) => grouping === params.get("view")),
    severities: split(params.get("severity")),
    fixableOnly: params.get("fixable") === "true",
    focus: readFocus(params),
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
  set("view", view.grouping)
  set("namespace", view.namespaces?.join(","))
  set("type", view.types.join(","))
  set("search", view.search)
  set("severity", view.severities.join(","))
  set("fixable", view.fixableOnly ? "true" : undefined)
  for (const key of FOCUS_KEYS) set(key, view.focus?.[key])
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

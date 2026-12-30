export const API_BASE_URL = import.meta.env.VITE_API_BASE_URL || ""

export interface ApiResponse<T> {
  code: number
  message: string
  data?: T
  error?: {
    type?: string
    requestId?: string
  }
}

export interface ReportType {
  name: string
  kind: string
  namespaced: boolean
  apiVersion: string
  shortName?: string
}

export interface Cluster {
  name: string
  description?: string
  syncState?: string
  observedAt?: string
  stale?: boolean
  dataComplete?: boolean
}

export interface Namespace {
  cluster: string
  name: string
  description?: string
}

export interface Report {
  type: string
  cluster: string
  namespace: string
  name: string
  status?: string
  resourceVersion?: string
  stale?: boolean
  data: unknown
  ref?: ReportRef
  updated_at?: string
}

export interface ReportRef {
  cluster: string
  namespace: string
  type: string
  name: string
}

export const SORT_KEYS = ["critical", "high", "medium", "low", "unknown", "scanned"] as const
export type SortKey = (typeof SORT_KEYS)[number]

/** The highest count or the newest scan comes first, unless ascending. */
export interface ReportSort {
  by: SortKey
  ascending: boolean
}

export interface ReportListQuery {
  cluster: string
  types: string[]
  namespaces?: string[]
  search?: string
  issuesOnly?: boolean
  sort: ReportSort
  page: number
  pageSize: number
}

export interface PaginatedResponse<T> {
  total: number
  withVulnerabilities?: number
  page: number
  pageSize: number
  hasNext?: boolean
  data: T[]
}

export interface SeverityTotals {
  critical: number
  high: number
  medium: number
  low: number
  /** Findings without a severity. */
  unknown: number
}

export interface TypeBreakdown extends SeverityTotals {
  scanned: number
  failed: number
  /** Reports that count findings by severity; an SBOM does not. */
  rated: number
}

export interface WorkloadSummary {
  cluster: string
  namespace: string
  name: string
  resource?: string
  container?: string
  type: string
  critical: number
  high: number
}

export interface ClusterSummary {
  name: string
  critical: number
  high: number
}

export interface NamespaceSummary {
  cluster?: string
  name: string
  critical: number
  high: number
}

export interface ClusterOverview {
  total_reports: number
  severity_totals: SeverityTotals
  /** Vulnerabilities with every image counted once, however many containers run it. */
  /** Every vulnerability once, however many containers have it. */
  vulnerabilities: SeverityTotals & { fixable: SeverityTotals }
  scan_types_breakdown: Record<string, TypeBreakdown>
  top_vulnerable_workloads: WorkloadSummary[]
  vulnerable_clusters?: ClusterSummary[]
  vulnerable_namespaces?: NamespaceSummary[]
}

/** The place and text that the lists across reports are limited to. */
export interface PlaceQuery {
  cluster?: string
  search?: string
}

export interface VulnerabilityQuery extends PlaceQuery {
  severities: string[]
  fixableOnly: boolean
}

export interface Vulnerability {
  id: string
  severity: keyof SeverityTotals
  title?: string
  link?: string
  fixable: boolean
  packages: string[]
  containers: number
  images: number
}

export interface VulnerabilityPage extends PaginatedResponse<Vulnerability> {
  /** Vulnerabilities by severity, before the severity filter. */
  severities: SeverityTotals
}

export interface AffectedPackage {
  report: ReportRef
  resource_kind?: string
  resource_name?: string
  container?: string
  image?: string
  /** The image without its registry. */
  image_name?: string
  package: string
  installed: string
  fixed?: string
}

export interface VulnerabilityDetails extends Vulnerability {
  affected: AffectedPackage[]
}

export interface ImageSummary extends SeverityTotals {
  image: string
  /** The image without its registry. */
  name?: string
  digest?: string
  fixable: SeverityTotals
  containers: number
  clusters: string[]
  used_by?: string[]
  scanned_at?: string
  /** The newest report of the image. */
  report: ReportRef
}

const vulnerabilityParams = (query: VulnerabilityQuery) => {
  const params = placeParams(query)
  if (query.severities.length > 0) params.set("severity", query.severities.join(","))
  if (query.fixableOnly) params.set("fixable", "true")
  return params
}

const placeParams = ({ cluster, search }: PlaceQuery) => {
  const params = new URLSearchParams()
  if (cluster) params.set("cluster", cluster)
  if (search) params.set("search", search)
  return params
}

const paged = (params: URLSearchParams, page: number, pageSize: number) => {
  params.set("page", String(page))
  params.set("pageSize", String(pageSize))
  return params
}

const asCsv = (path: string, params: URLSearchParams) => {
  params.set("format", "csv")
  return `${API_BASE_URL}${path}?${params}`
}

export interface TrendRecord {
  timestamp: string
  cluster: string
  namespace?: string
  critical: number
  high: number
  medium: number
}

export const CLUSTER_SCOPED_NAMESPACE = "_"

export class ApiError extends Error {
  readonly status: number
  readonly type?: string
  readonly requestId?: string

  constructor(status: number, message: string, type?: string, requestId?: string) {
    super(message)
    this.name = "ApiError"
    this.status = status
    this.type = type
    this.requestId = requestId
  }
}

// Browsers cancel in-flight requests when the user navigates away (Firefox
// rejects them with "NetworkError when attempting to fetch resource"), and
// the rejection can surface once a back/forward-cached page is shown again.
// Requests that were running when the page was left are reported as aborted,
// which callers already ignore, instead of as failures.
let pageLeftAt = -1
if (typeof window !== "undefined") {
  const markLeft = () => {
    pageLeftAt = performance.now()
  }
  window.addEventListener("beforeunload", markLeft)
  window.addEventListener("pagehide", markLeft)
}

export function wasInterruptedByNavigation(startedAt: number): boolean {
  return pageLeftAt >= startedAt
}

function navigationAbortError(): DOMException {
  return new DOMException("Request cancelled because the page was left", "AbortError")
}

async function fetchApi<T>(url: string, signal?: AbortSignal): Promise<T> {
  const startedAt = performance.now()
  let response: Response
  try {
    response = await fetch(`${API_BASE_URL}${url}`, {
      cache: "no-store",
      signal,
      credentials: "include",
      headers: {
        "Cache-Control": "no-cache",
      },
    })
  } catch (err) {
    if (err instanceof TypeError && wasInterruptedByNavigation(startedAt)) {
      throw navigationAbortError()
    }
    throw err
  }
  const result: ApiResponse<T> | undefined = await response.json().catch(() => undefined)
  if (result === undefined && wasInterruptedByNavigation(startedAt)) {
    throw navigationAbortError()
  }
  if (!response.ok) {
    if (response.status === 401) {
      window.dispatchEvent(new CustomEvent("trivy-ui:auth-expired"))
    } else if (response.status === 403) {
      window.dispatchEvent(new CustomEvent("trivy-ui:access-denied"))
    } else if (response.status === 503) {
      window.dispatchEvent(new CustomEvent("trivy-ui:service-unavailable"))
    }
    throw new ApiError(
      response.status,
      result?.message || `HTTP error! status: ${response.status}`,
      result?.error?.type,
      result?.error?.requestId,
    )
  }
  if (!result || result.code !== 0) {
    throw new ApiError(
      response.status,
      result?.message || `HTTP error! status: ${response.status}`,
      result?.error?.type,
      result?.error?.requestId,
    )
  }
  return result.data as T
}

export interface AuthMe {
  enabled: boolean
  mode: "none" | "local" | "oidc"
  authenticated: boolean
  provider?: string
  methods?: string[]
  username?: string
  groups?: string[]
  permissions?: Permission[]
}

export interface Permission {
  cluster: string
  namespace: string
  reportType: string
  effect: "allow" | "deny"
}

async function sendAuth<T>(url: string, body?: unknown): Promise<T> {
  const response = await fetch(`${API_BASE_URL}${url}`, {
    method: "POST",
    credentials: "include",
    headers: { "Content-Type": "application/json" },
    body: body === undefined ? undefined : JSON.stringify(body),
  })
  const result = await response.json().catch(() => ({ message: "Request failed" }))
  if (!response.ok) {
    if (response.status === 401) {
      window.dispatchEvent(new CustomEvent("trivy-ui:auth-expired"))
    } else if (response.status === 503) {
      window.dispatchEvent(new CustomEvent("trivy-ui:service-unavailable"))
    }
    throw new ApiError(
      response.status,
      result.message || `HTTP error! status: ${response.status}`,
      result.error?.type,
      result.error?.requestId,
    )
  }
  return result.data as T
}

export const api = {
  getAuthMe: async (): Promise<AuthMe> => {
    const response = await fetch(`${API_BASE_URL}/api/v1/auth/me`, {
      credentials: "include",
      cache: "no-store",
    })
    const result: ApiResponse<AuthMe> = await response
      .json()
      .catch(() => ({ message: "Request failed" }))
    if (!response.ok && response.status !== 401) {
      throw new ApiError(
        response.status,
        result.message || `HTTP error! status: ${response.status}`,
        result.error?.type,
        result.error?.requestId,
      )
    }
    return (
      result.data || {
        enabled: true,
        mode: "local",
        authenticated: false,
        provider: "local",
        methods: ["password"],
      }
    )
  },

  login: (username: string, password: string) =>
    sendAuth<{ username: string }>("/api/v1/auth/login", { username, password }),

  oidcLoginUrl: (returnTo: string) =>
    `${API_BASE_URL}/api/v1/auth/oidc/login?returnTo=${encodeURIComponent(returnTo)}`,

  logout: () => sendAuth<void>("/api/v1/auth/logout"),

  getOverview: (
    cluster?: string,
    namespaces?: string[],
    signal?: AbortSignal,
  ): Promise<ClusterOverview> => {
    const params = new URLSearchParams()
    if (cluster) params.set("cluster", cluster)
    if (namespaces?.length) params.set("namespace", namespaces.join(","))
    return fetchApi<ClusterOverview>(`/api/v1/overview?${params}`, signal)
  },

  getVulnerabilities: (
    query: VulnerabilityQuery,
    page: number,
    pageSize: number,
    signal?: AbortSignal,
  ): Promise<VulnerabilityPage> =>
    fetchApi(
      `/api/v1/vulnerabilities?${paged(vulnerabilityParams(query), page, pageSize)}`,
      signal,
    ),

  vulnerabilitiesCsvUrl: (query: VulnerabilityQuery) =>
    asCsv("/api/v1/vulnerabilities", vulnerabilityParams(query)),

  getVulnerability: (
    id: string,
    cluster?: string,
    signal?: AbortSignal,
  ): Promise<VulnerabilityDetails> =>
    fetchApi(
      `/api/v1/vulnerabilities/${encodeURIComponent(id)}?${placeParams({ cluster })}`,
      signal,
    ),

  getImages: (
    query: PlaceQuery,
    page: number,
    pageSize: number,
    signal?: AbortSignal,
  ): Promise<PaginatedResponse<ImageSummary>> =>
    fetchApi(`/api/v1/images?${paged(placeParams(query), page, pageSize)}`, signal),

  imagesCsvUrl: (query: PlaceQuery) => asCsv("/api/v1/images", placeParams(query)),

  getOverviewTrends: (
    cluster?: string,
    days: number = 30,
    signal?: AbortSignal,
  ): Promise<TrendRecord[]> => {
    let url = `/api/v1/overview/trends?days=${days}`
    if (cluster) url += `&cluster=${encodeURIComponent(cluster)}`
    return fetchApi<TrendRecord[]>(url, signal)
  },

  getClusters: (signal?: AbortSignal): Promise<Cluster[]> => {
    return fetchApi<Cluster[]>("/api/v1/clusters", signal)
  },

  getNamespaces: (cluster: string, signal?: AbortSignal): Promise<Namespace[]> => {
    return fetchApi<Namespace[]>(
      `/api/v1/clusters/${encodeURIComponent(cluster)}/namespaces`,
      signal,
    )
  },

  getTypes: (cluster?: string, signal?: AbortSignal): Promise<ReportType[]> => {
    const query = cluster ? `?cluster=${encodeURIComponent(cluster)}` : ""
    return fetchApi<ReportType[]>(`/api/v1/report-types${query}`, signal)
  },

  getReports: (
    query: ReportListQuery,
    signal?: AbortSignal,
  ): Promise<PaginatedResponse<Report>> => {
    const params = new URLSearchParams({
      type: query.types.join(","),
      cluster: query.cluster,
      page: String(query.page),
      pageSize: String(query.pageSize),
      sort: query.sort.by,
    })
    if (query.sort.ascending) params.set("order", "asc")
    if (query.namespaces?.length) params.set("namespace", query.namespaces.join(","))
    if (query.search) params.set("search", query.search)
    if (query.issuesOnly) params.set("onlyVulnerable", "true")
    return fetchApi<PaginatedResponse<Report>>(`/api/v1/reports?${params}`, signal)
  },

  getReportDetails: (
    cluster: string,
    namespace: string,
    typeName: string,
    reportName: string,
    signal?: AbortSignal,
  ): Promise<Report> => {
    const namespaceSegment = namespace || CLUSTER_SCOPED_NAMESPACE
    const url = `/api/v1/reports/${encodeURIComponent(cluster)}/${encodeURIComponent(typeName)}/${encodeURIComponent(namespaceSegment)}/${encodeURIComponent(reportName)}`
    return fetchApi<Report>(url, signal)
  },
}

import {
  infiniteQueryOptions,
  keepPreviousData,
  QueryClient,
  queryOptions,
} from "@tanstack/react-query"
import {
  api,
  ApiError,
  type PaginatedResponse,
  type PlaceQuery,
  type ReportListQuery,
  type ReportRef,
  type VulnerabilityQuery,
} from "../api/client"

const REFRESH_INTERVAL = 15_000
const PAGE_SIZE = 50
const MAX_RETRIES = 2

export const queryClient = new QueryClient({
  defaultOptions: {
    queries: {
      refetchInterval: REFRESH_INTERVAL,
      refetchOnWindowFocus: "always",
      staleTime: REFRESH_INTERVAL,
      // The server answered: asking again does not change a refusal.
      retry: (failures, error) => !(error instanceof ApiError) && failures < MAX_RETRIES,
    },
  },
})

/** A list that grows while it is scrolled. */
const growing = {
  initialPageParam: 1,
  getNextPageParam: (last: PaginatedResponse<unknown>, _pages: unknown, page: number) =>
    page * PAGE_SIZE < last.total ? page + 1 : undefined,
  // The last list stays until the next one arrives, so that changing a
  // filter does not make the page jump.
  placeholderData: keepPreviousData,
}

/** Every request of the dashboard, with the key under which its answer is cached. */
export const queries = {
  clusters: () =>
    queryOptions({ queryKey: ["clusters"], queryFn: ({ signal }) => api.getClusters(signal) }),

  types: (cluster?: string) =>
    queryOptions({
      queryKey: ["types", cluster],
      queryFn: ({ signal }) => api.getTypes(cluster, signal),
    }),

  namespaces: (cluster?: string) =>
    queryOptions({
      queryKey: ["namespaces", cluster],
      queryFn: ({ signal }) => api.getNamespaces(cluster!, signal),
      enabled: cluster !== undefined,
    }),

  overview: (cluster?: string, namespaces?: string[]) =>
    queryOptions({
      queryKey: ["overview", cluster, namespaces],
      queryFn: ({ signal }) => api.getOverview(cluster, namespaces, signal),
    }),

  trends: (cluster?: string) =>
    queryOptions({
      queryKey: ["trends", cluster],
      queryFn: ({ signal }) => api.getOverviewTrends(cluster, 30, signal),
    }),

  reports: (query: Omit<ReportListQuery, "page" | "pageSize">) =>
    infiniteQueryOptions({
      queryKey: ["reports", query],
      queryFn: ({ signal, pageParam }) =>
        api.getReports({ ...query, page: pageParam, pageSize: PAGE_SIZE }, signal),
      ...growing,
    }),

  vulnerabilities: (query: VulnerabilityQuery) =>
    infiniteQueryOptions({
      queryKey: ["vulnerabilities", query],
      queryFn: ({ signal, pageParam }) =>
        api.getVulnerabilities(query, pageParam, PAGE_SIZE, signal),
      ...growing,
    }),

  vulnerability: (id: string, cluster?: string) =>
    queryOptions({
      queryKey: ["vulnerability", cluster, id],
      queryFn: ({ signal }) => api.getVulnerability(id, cluster, signal),
    }),

  images: (query: PlaceQuery) =>
    infiniteQueryOptions({
      queryKey: ["images", query],
      queryFn: ({ signal, pageParam }) => api.getImages(query, pageParam, PAGE_SIZE, signal),
      ...growing,
    }),

  report: ({ cluster, namespace, type, name }: ReportRef) =>
    queryOptions({
      queryKey: ["report", cluster, namespace, type, name],
      queryFn: ({ signal }) => api.getReportDetails(cluster, namespace, type, name, signal),
    }),
}

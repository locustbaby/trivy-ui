import { useCallback, useEffect, useRef, useState, type MouseEvent } from "react"
import { Clock, Container, Folder, Loader2, Share2 } from "lucide-react"
import { api, type Report, type ReportListQuery, type ReportRef } from "../api/client"
import { reportTypeStyle } from "../lib/reportTypes"
import { summarizeReport } from "../lib/reportSummary"
import { toast } from "../lib/toast"
import { usePolling } from "../lib/usePolling"
import { reportLink } from "../lib/useView"
import { RowChevron } from "./ui/panel"
import { SeverityBadges } from "./ui/severity"
import { EmptyState, ErrorState, LoadingState } from "./ui/state"
import { TypeIcon } from "./ui/type-icon"

const PAGE_SIZE = 50

const reportKey = (report: Report) => [report.type, report.namespace, report.name].join("/")

function copyLink(report: ReportRef, event: MouseEvent) {
  event.stopPropagation()
  navigator.clipboard.writeText(reportLink(report)).then(
    () => toast("Link copied", "success"),
    () => toast("The link could not be copied", "error"),
  )
}

interface ReportCardProps {
  report: Report
  showType: boolean
  showNamespace: boolean
  onSelect: (report: ReportRef) => void
}

function ReportCard({ report, showType, showNamespace, onSelect }: ReportCardProps) {
  const summary = summarizeReport(report)
  const reference: ReportRef = {
    cluster: report.cluster,
    namespace: report.namespace,
    type: report.type,
    name: report.name,
  }
  return (
    <div className="group relative flex items-center gap-3.5 rounded-xl border bg-card p-4 transition-all duration-200 hover:-translate-y-0.5 hover:border-primary/30 hover:shadow-lg">
      {showType && <TypeIcon type={report.type} className="p-2" />}
      <div className="min-w-0 flex-1">
        <div className="mb-1.5 flex flex-wrap items-center gap-2.5">
          {summary.kind && (
            <span className="rounded border bg-muted px-1.5 py-0.5 font-mono text-[10px] font-semibold text-muted-foreground">
              {summary.kind}
            </span>
          )}
          <button
            type="button"
            title={report.name}
            onClick={() => onSelect(reference)}
            className="max-w-full truncate text-left text-base font-semibold after:absolute after:inset-0"
          >
            {summary.name}
            {summary.container && summary.container !== summary.name && (
              <span className="font-normal text-muted-foreground"> / {summary.container}</span>
            )}
          </button>
          {summary.counts ? (
            <SeverityBadges counts={summary.counts} />
          ) : (
            summary.components > 0 && (
              <span className="text-xs text-muted-foreground">
                {summary.components.toLocaleString()} components
              </span>
            )
          )}
        </div>
        <div className="flex flex-wrap gap-x-4 gap-y-1 text-sm text-muted-foreground">
          {showType && <span>{reportTypeStyle(report.type).title}</span>}
          {showNamespace && report.namespace && (
            <span className="inline-flex items-center gap-1">
              <Folder className="h-3.5 w-3.5" />
              {report.namespace}
            </span>
          )}
          {summary.image && (
            <span className="inline-flex min-w-0 items-center gap-1">
              <Container className="h-3.5 w-3.5 shrink-0" />
              <span className="truncate">{summary.image}</span>
            </span>
          )}
          {summary.scannedAt && (
            <span className="inline-flex items-center gap-1">
              <Clock className="h-3.5 w-3.5" />
              {new Date(summary.scannedAt).toLocaleString()}
            </span>
          )}
        </div>
      </div>
      <button
        type="button"
        onClick={(event) => copyLink(reference, event)}
        aria-label="Copy link to this report"
        title="Copy link to this report"
        className="relative z-10 rounded-lg p-2 text-muted-foreground opacity-0 transition-opacity hover:bg-muted hover:text-foreground focus-visible:opacity-100 group-hover:opacity-100"
      >
        <Share2 className="h-4 w-4" />
      </button>
      <RowChevron />
    </div>
  )
}

interface ReportsListProps {
  query: Omit<ReportListQuery, "page" | "pageSize">
  showType: boolean
  showNamespace: boolean
  onSelectReport: (report: ReportRef) => void
}

export function ReportsList({ query, showType, showNamespace, onSelectReport }: ReportsListProps) {
  const queryKey = JSON.stringify(query)
  const [extent, setExtent] = useState({ queryKey, pages: 1 })
  const pages = extent.queryKey === queryKey ? extent.pages : 1
  const endOfList = useRef<HTMLDivElement>(null)

  // All loaded pages are read again on each refresh, so reports that move
  // between pages are neither lost nor repeated.
  const { data, error, refresh } = usePolling(
    queryKey,
    useCallback(
      async (signal: AbortSignal) => {
        const request = JSON.parse(queryKey) as ReportsListProps["query"]
        const responses = await Promise.all(
          Array.from({ length: pages }, (_, index) =>
            api.getReports({ ...request, page: index + 1, pageSize: PAGE_SIZE }, signal),
          ),
        )
        const reports = new Map<string, Report>()
        for (const report of responses.flatMap((response) => response.data)) {
          reports.set(reportKey(report), report)
        }
        return { reports: [...reports.values()], total: responses[0].total, pages }
      },
      [queryKey, pages],
    ),
  )

  useEffect(() => {
    if (pages > 1) refresh()
  }, [pages, refresh])

  const loadedPages = data?.pages ?? 0
  const hasMore = data !== undefined && loadedPages * PAGE_SIZE < data.total
  useEffect(() => {
    const target = endOfList.current
    if (!hasMore || !target) return
    const observer = new IntersectionObserver((entries) => {
      if (entries[0].isIntersecting) setExtent({ queryKey, pages: loadedPages + 1 })
    })
    observer.observe(target)
    return () => observer.disconnect()
  }, [hasMore, loadedPages, queryKey])

  if (!data) {
    return error ? (
      <ErrorState message={error} onRetry={refresh} />
    ) : (
      <LoadingState label="Loading reports..." />
    )
  }
  if (data.total === 0) return <EmptyState>No reports match this selection</EmptyState>

  return (
    <div className="flex flex-col gap-3">
      <p className="text-sm text-muted-foreground">
        <span className="font-semibold text-foreground">{data.total.toLocaleString()}</span>{" "}
        reports, most severe first
      </p>
      {data.reports.map((report) => (
        <ReportCard
          key={reportKey(report)}
          report={report}
          showType={showType}
          showNamespace={showNamespace}
          onSelect={onSelectReport}
        />
      ))}
      {hasMore && (
        <div ref={endOfList} className="flex justify-center py-6">
          <Loader2 className="h-5 w-5 animate-spin text-muted-foreground" />
        </div>
      )}
    </div>
  )
}

import { useCallback, useEffect, useRef, useState } from "react"
import { Loader2 } from "lucide-react"
import { api, type Report, type ReportListQuery, type ReportRef } from "../api/client"
import { reportTypeStyle } from "../lib/reportTypes"
import { summarizeReport } from "../lib/reportSummary"
import { SEVERITIES, severityColumn } from "../lib/severity"
import { usePolling } from "../lib/usePolling"
import { cn, timeAgo } from "../lib/utils"
import { SeverityCell } from "./ui/severity"
import { EmptyState, ErrorState, LoadingState } from "./ui/state"
import { TypeIcon } from "./ui/type-icon"

const PAGE_SIZE = 50
const ROW = "flex items-center gap-3 px-4"
const TIME_COLUMN = "hidden w-20 shrink-0 text-right text-xs text-muted-foreground lg:block"

const reportKey = (report: Report) => [report.type, report.namespace, report.name].join("/")

interface ReportRowProps {
  report: Report
  showNamespace: boolean
  onSelect: (report: ReportRef) => void
}

function ReportRow({ report, showNamespace, onSelect }: ReportRowProps) {
  const summary = summarizeReport(report)
  const { cluster, namespace, type, name } = report
  const details = [
    showNamespace && namespace,
    summary.kind,
    summary.image,
    summary.components > 0 && `${summary.components.toLocaleString()} components`,
    summary.controls && `${summary.controls.failed} of ${summary.controls.total} controls failed`,
  ].filter(Boolean)
  return (
    <button
      type="button"
      title={name}
      onClick={() => onSelect({ cluster, namespace, type, name })}
      className={cn(ROW, "group w-full py-3 text-left transition-colors hover:bg-primary/5")}
    >
      <span title={reportTypeStyle(type).title}>
        <TypeIcon type={type} className="p-2" />
      </span>
      <span className="min-w-0 flex-1">
        <span className="block truncate font-semibold transition-colors group-hover:text-primary">
          {summary.name}
          {summary.container && summary.container !== summary.name && (
            <span className="font-normal text-muted-foreground"> / {summary.container}</span>
          )}
        </span>
        <span className="block truncate text-xs text-muted-foreground">{details.join(" · ")}</span>
      </span>
      {SEVERITIES.map((severity) => (
        <SeverityCell key={severity} severity={severity} count={summary.counts?.[severity]} />
      ))}
      <span
        className={TIME_COLUMN}
        title={summary.scannedAt && new Date(summary.scannedAt).toLocaleString()}
      >
        {summary.scannedAt && timeAgo(summary.scannedAt)}
      </span>
    </button>
  )
}

interface ReportsListProps {
  query: Omit<ReportListQuery, "page" | "pageSize">
  showNamespace: boolean
  onSelectReport: (report: ReportRef) => void
}

export function ReportsList({ query, showNamespace, onSelectReport }: ReportsListProps) {
  const queryKey = JSON.stringify(query)
  const [extent, setExtent] = useState({ queryKey, pages: 1 })
  const pages = extent.queryKey === queryKey ? extent.pages : 1
  const endOfList = useRef<HTMLDivElement>(null)

  // All loaded pages are read again on each refresh, so reports that move
  // between pages are neither lost nor repeated.
  const {
    data: current,
    error,
    refresh,
  } = usePolling(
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
        return { reports: [...reports.values()], total: responses[0].total, pages, showNamespace }
      },
      [queryKey, pages, showNamespace],
    ),
  )

  // The last list stays, dimmed, until the next one arrives, so that changing a
  // filter does not make the page jump.
  const [latest, setLatest] = useState(current)
  if (current && current !== latest) setLatest(current)
  const data = current ?? latest

  useEffect(() => {
    if (pages > 1) refresh()
  }, [pages, refresh])

  const loadedPages = current?.pages ?? 0
  const hasMore = current !== undefined && loadedPages * PAGE_SIZE < current.total
  useEffect(() => {
    const target = endOfList.current
    if (!hasMore || !target) return
    const observer = new IntersectionObserver((entries) => {
      if (entries[0].isIntersecting) setExtent({ queryKey, pages: loadedPages + 1 })
    })
    observer.observe(target)
    return () => observer.disconnect()
  }, [hasMore, loadedPages, queryKey])

  if (!current && error) return <ErrorState message={error} onRetry={refresh} />
  if (!data) return <LoadingState label="Loading reports..." />
  if (data.total === 0) return <EmptyState>No reports match this selection</EmptyState>

  return (
    <div
      className={cn(
        "rounded-2xl border bg-card shadow-sm transition-opacity",
        !current && "opacity-50",
      )}
    >
      <div className={cn(ROW, "border-b py-2.5 text-xs font-medium text-muted-foreground")}>
        <span className="flex-1">{data.total.toLocaleString()} reports</span>
        {SEVERITIES.map((severity) => (
          <span key={severity} className={cn(severityColumn(severity), "capitalize")}>
            {severity}
          </span>
        ))}
        <span className={TIME_COLUMN}>Scanned</span>
      </div>
      <div className="divide-y">
        {data.reports.map((report) => (
          <ReportRow
            key={reportKey(report)}
            report={report}
            showNamespace={data.showNamespace}
            onSelect={onSelectReport}
          />
        ))}
      </div>
      {hasMore && (
        <div ref={endOfList} className="flex justify-center py-6">
          <Loader2 className="h-5 w-5 animate-spin text-muted-foreground" />
        </div>
      )}
    </div>
  )
}

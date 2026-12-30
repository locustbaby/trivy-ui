import { useEffect, useMemo, useRef } from "react"
import { useInfiniteQuery } from "@tanstack/react-query"
import { Loader2 } from "lucide-react"
import { type Report, type ReportListQuery, type ReportRef } from "../api/client"
import { reportTypeStyle } from "../lib/reportTypes"
import { summarizeReport } from "../lib/reportSummary"
import { SEVERITIES, severityColumn } from "../lib/severity"
import { queries } from "../lib/queries"
import { cn, timeAgo } from "../lib/utils"
import { SeverityCell } from "./ui/severity"
import { EmptyState, ErrorState, LoadingState } from "./ui/state"
import { TypeIcon } from "./ui/type-icon"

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
  const {
    data,
    error,
    refetch,
    isPlaceholderData,
    hasNextPage,
    isFetchingNextPage,
    fetchNextPage,
  } = useInfiniteQuery(queries.reports(query))
  const endOfList = useRef<HTMLDivElement>(null)

  // A report that moved between pages while they were read appears once.
  const reports = useMemo(
    () => [
      ...new Map(
        data?.pages.flatMap((page) => page.data).map((report) => [reportKey(report), report]),
      ).values(),
    ],
    [data],
  )

  const loadMore = hasNextPage && !isFetchingNextPage && !isPlaceholderData
  useEffect(() => {
    const target = endOfList.current
    if (!loadMore || !target) return
    const observer = new IntersectionObserver((entries) => {
      if (entries[0].isIntersecting) void fetchNextPage()
    })
    observer.observe(target)
    return () => observer.disconnect()
  }, [loadMore, fetchNextPage])

  if (!data) {
    return error ? (
      <ErrorState message={error.message} onRetry={() => void refetch()} />
    ) : (
      <LoadingState label="Loading reports..." />
    )
  }
  const { total } = data.pages[0]
  if (total === 0) return <EmptyState>No reports match this selection</EmptyState>

  return (
    <div
      className={cn(
        "rounded-2xl border bg-card shadow-sm transition-opacity",
        isPlaceholderData && "opacity-50",
      )}
    >
      <div className={cn(ROW, "border-b py-2.5 text-xs font-medium text-muted-foreground")}>
        <span className="flex-1">{total.toLocaleString()} reports</span>
        {SEVERITIES.map((severity) => (
          <span key={severity} className={cn(severityColumn(severity), "capitalize")}>
            {severity}
          </span>
        ))}
        <span className={TIME_COLUMN}>Scanned</span>
      </div>
      <div className="divide-y">
        {reports.map((report) => (
          <ReportRow
            key={reportKey(report)}
            report={report}
            showNamespace={showNamespace}
            onSelect={onSelectReport}
          />
        ))}
      </div>
      {hasNextPage && (
        <div ref={endOfList} className="flex justify-center py-6">
          <Loader2 className="h-5 w-5 animate-spin text-muted-foreground" />
        </div>
      )}
    </div>
  )
}

import { useCallback, useMemo } from "react"
import { useInfiniteQuery } from "@tanstack/react-query"
import { type Report, type ReportListQuery, type ReportRef, type ReportSort } from "../api/client"
import { reportTypeStyle } from "../lib/reportTypes"
import { scannedName, summarizeReport } from "../lib/reportSummary"
import { SEVERITIES, severityColumn } from "../lib/severity"
import { queries } from "../lib/queries"
import { cn, timeAgo } from "../lib/utils"
import { LinkRow } from "./LinkRow"
import { LoadMore } from "./LoadMore"
import { SeverityCells } from "./Severity"
import { SortHead } from "./SortHead"
import { EmptyState, ErrorState, LoadingState } from "./States"
import { TypeIcon } from "./TypeIcon"
import { Card } from "./ui/card"
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "./ui/table"

const TIME_COLUMN = "hidden w-28 whitespace-nowrap text-right text-muted-foreground lg:table-cell"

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
    summary.controls &&
      (summary.controls.total > 0
        ? `${summary.controls.failed} of ${summary.controls.total} controls failed`
        : "Not assessed yet"),
  ].filter(Boolean)
  return (
    <LinkRow
      icon={
        <span title={reportTypeStyle(type).title}>
          <TypeIcon type={type} />
        </span>
      }
      title={scannedName(summary.name, summary.container)}
      hint={name}
      detail={details.join(" · ")}
      onClick={() => onSelect({ cluster, namespace, type, name })}
    >
      <SeverityCells counts={summary.counts} />
      <TableCell
        className={TIME_COLUMN}
        title={summary.scannedAt && new Date(summary.scannedAt).toLocaleString()}
      >
        {summary.scannedAt && timeAgo(summary.scannedAt)}
      </TableCell>
    </LinkRow>
  )
}

interface ReportsListProps {
  query: Omit<ReportListQuery, "page" | "pageSize">
  showNamespace: boolean
  onSort: (sort: ReportSort) => void
  onSelectReport: (report: ReportRef) => void
}

export function ReportsList({ query, showNamespace, onSort, onSelectReport }: ReportsListProps) {
  const {
    data,
    error,
    refetch,
    isPlaceholderData,
    hasNextPage,
    isFetchingNextPage,
    fetchNextPage,
  } = useInfiniteQuery(queries.reports(query))

  // A report that moved between pages while they were read appears once.
  const reports = useMemo(
    () => [
      ...new Map(
        data?.pages.flatMap((page) => page.data).map((report) => [reportKey(report), report]),
      ).values(),
    ],
    [data],
  )

  const loadMore = useCallback(() => void fetchNextPage(), [fetchNextPage])

  if (!data) {
    return error ? (
      <ErrorState message={error.message} onRetry={() => void refetch()} />
    ) : (
      <LoadingState />
    )
  }
  const { total } = data.pages[0]
  if (total === 0) return <EmptyState>No reports match this selection</EmptyState>

  return (
    <Card
      className={cn(
        "p-2 transition-opacity [&>div]:overflow-visible",
        isPlaceholderData && "opacity-50",
      )}
    >
      <Table>
        <TableHeader className="sticky top-14 z-10 bg-card shadow-sm">
          <TableRow>
            <TableHead>{total.toLocaleString()} reports</TableHead>
            {SEVERITIES.map((severity) => (
              <SortHead
                key={severity}
                column={severity}
                sort={query.sort}
                onSort={onSort}
                className={severityColumn(severity)}
              />
            ))}
            <SortHead column="scanned" sort={query.sort} onSort={onSort} className={TIME_COLUMN} />
          </TableRow>
        </TableHeader>
        <TableBody>
          {reports.map((report) => (
            <ReportRow
              key={reportKey(report)}
              report={report}
              showNamespace={showNamespace}
              onSelect={onSelectReport}
            />
          ))}
        </TableBody>
      </Table>
      {hasNextPage && (
        <LoadMore onVisible={isFetchingNextPage || isPlaceholderData ? undefined : loadMore} />
      )}
    </Card>
  )
}

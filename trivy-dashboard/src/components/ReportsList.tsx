import { useInfiniteQuery } from "@tanstack/react-query"
import { type Report, type ReportListQuery, type ReportRef, type ReportSort } from "../api/client"
import { reportTypeStyle } from "../lib/reportTypes"
import { scannedName, summarizeReport } from "../lib/reportSummary"
import { SEVERITIES, severityColumn } from "../lib/severity"
import { queries } from "../lib/queries"
import { timeAgo } from "../lib/utils"
import { GrowingTable } from "./GrowingTable"
import { LinkRow } from "./LinkRow"
import { SeverityCells } from "./Severity"
import { SortHead } from "./SortHead"
import { TypeIcon } from "./TypeIcon"
import { TableCell } from "./ui/table"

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
  return (
    <GrowingTable
      label="reports"
      list={useInfiniteQuery(queries.reports(query))}
      heads={
        <>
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
        </>
      }
      rowKey={reportKey}
      row={(report) => (
        <ReportRow
          key={reportKey(report)}
          report={report}
          showNamespace={showNamespace}
          onSelect={onSelectReport}
        />
      )}
    />
  )
}

import { useQuery } from "@tanstack/react-query"
import { type ReactNode } from "react"
import {
  type ClusterOverview,
  type ReportRef,
  type ReportType,
  type TypeBreakdown,
} from "../api/client"
import { reportTypeStyle } from "../lib/reportTypes"
import { queries } from "../lib/queries"
import { cn } from "../lib/utils"
import { TrendChart } from "./TrendChart"
import { PageHeader } from "./ui/page-header"
import { Panel, PanelRow } from "./ui/panel"
import { SeverityBadges, SeverityCards } from "./ui/severity"
import { EmptyState, ErrorState, LoadingState } from "./ui/state"
import { TypeIcon } from "./ui/type-icon"

interface OverviewDashboardProps {
  cluster: string
  reportTypes: ReportType[]
  overview?: ClusterOverview
  notice: ReactNode
  error?: string
  onRetry: () => void
  onSelectNamespace: (namespace: string) => void
  onSelectType: (type: ReportType) => void
  onSelectReport: (report: ReportRef) => void
}

const typeLabel = (type: ReportType) =>
  reportTypeStyle(type.name).title + (type.namespaced ? "" : " (cluster)")

function TypeProgress({
  type,
  stats,
  onClick,
}: {
  type: ReportType
  stats: TypeBreakdown
  onClick: () => void
}) {
  const clean = Math.round(((stats.rated - stats.failed) / stats.rated) * 100)
  const healthy = clean > 80
  return (
    <button
      type="button"
      onClick={onClick}
      className="w-full rounded-xl border bg-background/50 p-2.5 text-left transition-colors hover:bg-muted/40"
    >
      <span className="mb-1.5 flex items-center justify-between gap-2 text-xs">
        <span className="flex min-w-0 items-center gap-2">
          <TypeIcon type={type.name} className="p-1" />
          <span className="truncate font-semibold">{typeLabel(type)}</span>
        </span>
        {stats.rated > 0 && (
          <span
            className={cn(
              "whitespace-nowrap rounded px-1.5 text-[11px] font-semibold",
              healthy
                ? "bg-green-500/10 text-green-600 dark:text-green-400"
                : "bg-amber-500/10 text-amber-600 dark:text-amber-400",
            )}
          >
            {clean}% clean
          </span>
        )}
      </span>
      {stats.rated > 0 && (
        <span className="block h-1.5 w-full overflow-hidden rounded-full bg-muted">
          <span
            className={cn("block h-full rounded-full", healthy ? "bg-green-500" : "bg-orange-500")}
            style={{ width: `${clean}%` }}
          />
        </span>
      )}
      <span className="mt-1 flex justify-between text-[10px] text-muted-foreground">
        <span>{stats.scanned.toLocaleString()} scanned</span>
        {stats.rated > 0 && <span>{stats.failed.toLocaleString()} with issues</span>}
      </span>
    </button>
  )
}

export function OverviewDashboard({
  cluster,
  reportTypes,
  overview,
  notice,
  error,
  onRetry,
  onSelectNamespace,
  onSelectType,
  onSelectReport,
}: OverviewDashboardProps) {
  const trends = useQuery(queries.trends(cluster))
  if (!overview) return error ? <ErrorState message={error} onRetry={onRetry} /> : <LoadingState />

  const scannedTypes = reportTypes.filter((type) => overview.scan_types_breakdown[type.name])
  const namespaces = overview.vulnerable_namespaces ?? []
  const list = "scrollbar-thin max-h-[320px] flex-1 space-y-2 overflow-y-auto pr-1"

  return (
    <>
      <PageHeader title={cluster} detail={`${overview.total_reports.toLocaleString()} reports`}>
        {notice}
      </PageHeader>
      <SeverityCards totals={overview.severity_totals} />
      <div className="grid grid-cols-1 gap-5 lg:grid-cols-3">
        <Panel title="30-Day Trend" className="lg:col-span-2">
          {trends.data ? (
            <TrendChart points={trends.data} />
          ) : trends.error ? (
            <ErrorState message={trends.error.message} onRetry={() => void trends.refetch()} />
          ) : (
            <LoadingState />
          )}
        </Panel>
        <Panel title="Scan Breakdown" detail={`${scannedTypes.length} types`}>
          <div className={list}>
            {scannedTypes.map((type) => (
              <TypeProgress
                key={type.name}
                type={type}
                stats={overview.scan_types_breakdown[type.name]}
                onClick={() => onSelectType(type)}
              />
            ))}
          </div>
        </Panel>
      </div>
      <div className="grid grid-cols-1 gap-5 lg:grid-cols-2">
        <Panel title="Top Vulnerable Workloads">
          <div className={list}>
            {overview.top_vulnerable_workloads.map((workload) => (
              <PanelRow
                key={[workload.namespace, workload.type, workload.name].join("/")}
                title={workload.name}
                detail={[workload.namespace, reportTypeStyle(workload.type).title]
                  .filter(Boolean)
                  .join(" • ")}
                onClick={() => onSelectReport(workload)}
              >
                <SeverityBadges counts={{ critical: workload.critical, high: workload.high }} />
              </PanelRow>
            ))}
            {overview.top_vulnerable_workloads.length === 0 && (
              <EmptyState>No critical or high issues</EmptyState>
            )}
          </div>
        </Panel>
        <Panel title="Namespace Risk" detail={`${namespaces.length} with critical or high issues`}>
          <div className={list}>
            {namespaces.map((namespace) => (
              <PanelRow
                key={namespace.name}
                title={namespace.name || "Cluster level"}
                onClick={() => onSelectNamespace(namespace.name)}
              >
                <SeverityBadges counts={{ critical: namespace.critical, high: namespace.high }} />
              </PanelRow>
            ))}
            {namespaces.length === 0 && <EmptyState>No critical or high issues</EmptyState>}
          </div>
        </Panel>
      </div>
    </>
  )
}

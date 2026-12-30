import { useQuery } from "@tanstack/react-query"
import type { ReactNode } from "react"
import {
  type ClusterOverview,
  type ReportRef,
  type ReportType,
  type TypeBreakdown,
} from "../api/client"
import { queries } from "../lib/queries"
import { reportTypeStyle } from "../lib/reportTypes"
import { scannedName } from "../lib/reportSummary"
import type { FindingSeverity } from "../lib/severity"
import { LinkRow } from "./LinkRow"
import { SeverityCards, SeverityCells, SeverityHeads } from "./Severity"
import { EmptyState, ErrorState, LoadingState } from "./States"
import { TrendChart } from "./TrendChart"
import { TypeIcon } from "./TypeIcon"
import { Card, CardContent, CardHeader, CardTitle } from "./ui/card"
import { Progress } from "./ui/progress"
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "./ui/table"

/** The sidebar lists every namespace; the overview names those to look at first. */
const TOP = 10
const RANKED: FindingSeverity[] = ["critical", "high"]

interface OverviewDashboardProps {
  cluster: string
  reportTypes: ReportType[]
  overview?: ClusterOverview
  error?: string
  onRetry: () => void
  onSelectVulnerabilities: (severity: FindingSeverity) => void
  onSelectNamespace: (namespace: string) => void
  onSelectType: (type: ReportType) => void
  onSelectReport: (report: ReportRef) => void
}

const typeLabel = (type: ReportType) =>
  reportTypeStyle(type.name).title + (type.namespaced ? "" : " (cluster)")

function CleanShare({ label, stats }: { label: string; stats: TypeBreakdown }) {
  if (stats.rated === 0) return null
  const clean = Math.round(((stats.rated - stats.failed) / stats.rated) * 100)
  return (
    <span className="flex items-center gap-2">
      <Progress value={clean} aria-label={`${label}: reports without issues`} className="w-16" />
      <span className="w-10 text-right">{clean}%</span>
    </span>
  )
}

function RankedCard({
  title,
  empty,
  children,
}: {
  title: string
  empty: boolean
  children: ReactNode
}) {
  return (
    <Card>
      <CardHeader className="pb-2">
        <CardTitle>{title}</CardTitle>
      </CardHeader>
      <CardContent>
        {empty ? (
          <EmptyState>No critical or high issues</EmptyState>
        ) : (
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>Name</TableHead>
                <SeverityHeads severities={RANKED} />
              </TableRow>
            </TableHeader>
            <TableBody>{children}</TableBody>
          </Table>
        )}
      </CardContent>
    </Card>
  )
}

export function OverviewDashboard({
  cluster,
  reportTypes,
  overview,
  error,
  onRetry,
  onSelectVulnerabilities,
  onSelectNamespace,
  onSelectType,
  onSelectReport,
}: OverviewDashboardProps) {
  const trends = useQuery(queries.trends(cluster))
  if (!overview) return error ? <ErrorState message={error} onRetry={onRetry} /> : <LoadingState />

  const scannedTypes = reportTypes.filter((type) => overview.scan_types_breakdown[type.name])
  const workloads = overview.top_vulnerable_workloads.slice(0, TOP)
  const namespaces = (overview.vulnerable_namespaces ?? []).slice(0, TOP)

  return (
    <>
      <SeverityCards overview={overview} onSelectVulnerabilities={onSelectVulnerabilities} />
      <TrendChart points={trends.data ?? []} />
      <div className="grid items-start gap-4 lg:grid-cols-2">
        <RankedCard title="Top workloads" empty={workloads.length === 0}>
          {workloads.map((workload) => (
            <LinkRow
              key={[workload.namespace, workload.type, workload.name].join("/")}
              title={scannedName(workload.resource ?? workload.name, workload.container)}
              hint={workload.name}
              detail={[workload.namespace, reportTypeStyle(workload.type).title]
                .filter(Boolean)
                .join(" · ")}
              onClick={() => onSelectReport(workload)}
            >
              <SeverityCells counts={workload} severities={RANKED} />
            </LinkRow>
          ))}
        </RankedCard>
        <RankedCard title="Top namespaces" empty={namespaces.length === 0}>
          {namespaces.map((namespace) => (
            <LinkRow
              key={namespace.name}
              title={namespace.name || "Cluster level"}
              onClick={() => onSelectNamespace(namespace.name)}
            >
              <SeverityCells counts={namespace} severities={RANKED} />
            </LinkRow>
          ))}
        </RankedCard>
      </div>
      <Card>
        <CardHeader className="pb-2">
          <CardTitle>Report types</CardTitle>
        </CardHeader>
        <CardContent>
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>Type</TableHead>
                <TableHead className="hidden text-right sm:table-cell">Reports</TableHead>
                <SeverityHeads severities={RANKED} />
                <TableHead>Clean</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {scannedTypes.map((type) => {
                const stats = overview.scan_types_breakdown[type.name]
                return (
                  <LinkRow
                    key={type.name}
                    icon={<TypeIcon type={type.name} />}
                    title={typeLabel(type)}
                    onClick={() => onSelectType(type)}
                  >
                    <TableCell className="hidden text-right tabular-nums sm:table-cell">
                      {stats.scanned.toLocaleString()}
                    </TableCell>
                    <SeverityCells
                      counts={stats.rated > 0 ? stats : undefined}
                      severities={RANKED}
                    />
                    <TableCell className="tabular-nums">
                      <CleanShare label={typeLabel(type)} stats={stats} />
                    </TableCell>
                  </LinkRow>
                )
              })}
            </TableBody>
          </Table>
        </CardContent>
      </Card>
    </>
  )
}

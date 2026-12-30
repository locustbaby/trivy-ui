import { useQuery } from "@tanstack/react-query"
import type { Cluster } from "../api/client"
import { queries } from "../lib/queries"
import type { FindingSeverity } from "../lib/severity"
import { syncFailed, syncLabel } from "../lib/syncState"
import { LinkRow } from "./LinkRow"
import { SeverityCards, SeverityCells, SeverityHeads } from "./Severity"
import { ErrorState, LoadingState } from "./States"
import { TrendChart } from "./TrendChart"
import { Badge } from "./ui/badge"
import { Card } from "./ui/card"
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "./ui/table"

const RANKED: FindingSeverity[] = ["critical", "high"]

interface FleetOverviewProps {
  clusters: Cluster[]
  onSelectCluster: (cluster: string) => void
  onSelectVulnerabilities: (severity: FindingSeverity) => void
}

export function FleetOverview({
  clusters,
  onSelectCluster,
  onSelectVulnerabilities,
}: FleetOverviewProps) {
  const overview = useQuery(queries.overview())
  const trends = useQuery(queries.trends())
  if (!overview.data) {
    return overview.error ? (
      <ErrorState message={overview.error.message} onRetry={() => void overview.refetch()} />
    ) : (
      <LoadingState />
    )
  }
  const counts = new Map(overview.data.vulnerable_clusters?.map((entry) => [entry.name, entry]))
  const countOf = ({ name }: Cluster) => counts.get(name) ?? { critical: 0, high: 0 }
  const ranked = [...clusters].sort(
    (a, b) =>
      countOf(b).critical - countOf(a).critical ||
      countOf(b).high - countOf(a).high ||
      a.name.localeCompare(b.name),
  )
  const fleet = trends.data?.filter((point) => !point.cluster && !point.namespace) ?? []

  return (
    <>
      <SeverityCards overview={overview.data} onSelectVulnerabilities={onSelectVulnerabilities} />
      <TrendChart points={fleet} />
      <Card className="p-2">
        <Table>
          <TableHeader>
            <TableRow>
              <TableHead>Cluster</TableHead>
              <TableHead className="hidden sm:table-cell">Status</TableHead>
              <SeverityHeads severities={RANKED} />
            </TableRow>
          </TableHeader>
          <TableBody>
            {ranked.map((cluster) => (
              <LinkRow
                key={cluster.name}
                title={cluster.name}
                hint={cluster.name}
                onClick={() => onSelectCluster(cluster.name)}
              >
                <TableCell className="hidden whitespace-nowrap sm:table-cell">
                  <Badge variant={syncFailed(cluster) ? "destructive" : "secondary"}>
                    {syncLabel(cluster)}
                  </Badge>
                </TableCell>
                <SeverityCells counts={countOf(cluster)} severities={RANKED} />
              </LinkRow>
            ))}
          </TableBody>
        </Table>
      </Card>
    </>
  )
}

import { CircleAlert, Info, ShieldAlert, TriangleAlert, type LucideIcon } from "lucide-react"
import type { SeverityTotals } from "../api/client"
import {
  SEVERITIES,
  severityBadge,
  severityCard,
  severityText,
  type FindingSeverity,
} from "@/lib/severity"
import { cn } from "@/lib/utils"
import { Badge } from "./ui/badge"
import { Card, CardContent, CardHeader, CardTitle } from "./ui/card"
import { TableCell, TableHead } from "./ui/table"

const compact = new Intl.NumberFormat("en", { notation: "compact", maximumFractionDigits: 1 })

const ICONS: Record<FindingSeverity, LucideIcon> = {
  critical: ShieldAlert,
  high: TriangleAlert,
  medium: CircleAlert,
  low: Info,
}

function SeverityIcon({ severity }: { severity: FindingSeverity }) {
  const Icon = ICONS[severity]
  return <Icon className={cn("h-5 w-5", severityText(severity))} />
}

export function SeverityCards({ totals }: { totals: SeverityTotals }) {
  return (
    <div className="grid grid-cols-2 gap-4 lg:grid-cols-4">
      {SEVERITIES.map((severity) => (
        <Card key={severity} className={severityCard(severity)}>
          <CardHeader className="flex-row items-center justify-between space-y-0 pb-2">
            <CardTitle className="text-sm font-medium capitalize">{severity}</CardTitle>
            <SeverityIcon severity={severity} />
          </CardHeader>
          <CardContent>
            <div className={cn("text-2xl font-bold tabular-nums", severityText(severity))}>
              {totals[severity].toLocaleString()}
            </div>
          </CardContent>
        </Card>
      ))}
    </div>
  )
}

/** Critical and high as coloured numbers, for places too narrow for columns. */
export function SeverityCounts({ counts }: { counts: SeverityTotals }) {
  const present = (["critical", "high"] as const).filter((severity) => counts[severity] > 0)
  return present.map((severity) => (
    <span
      key={severity}
      title={`${counts[severity].toLocaleString()} ${severity}`}
      className={cn("text-xs tabular-nums", severityText(severity))}
    >
      {compact.format(counts[severity])}
    </span>
  ))
}

/** Narrow screens keep the two severities that decide what to open first. */
const column = (severity: FindingSeverity) =>
  cn("w-20 text-center", severity !== "critical" && severity !== "high" && "hidden md:table-cell")

interface SeverityColumnsProps {
  severities?: FindingSeverity[]
}

export function SeverityHeads({ severities = SEVERITIES }: SeverityColumnsProps) {
  return severities.map((severity) => (
    <TableHead key={severity} className={cn(column(severity), "capitalize")}>
      {severity}
    </TableHead>
  ))
}

/** Counts are absent for reports that list no findings, such as an SBOM. */
export function SeverityCells({
  counts,
  severities = SEVERITIES,
}: SeverityColumnsProps & { counts?: Partial<SeverityTotals> }) {
  return severities.map((severity) => {
    const count = counts?.[severity]
    return (
      <TableCell key={severity} className={cn(column(severity), "tabular-nums")}>
        {count ? (
          <Badge variant="outline" className={severityBadge(severity)}>
            {compact.format(count)}
          </Badge>
        ) : (
          <span className="text-muted-foreground">{count}</span>
        )}
      </TableCell>
    )
  })
}

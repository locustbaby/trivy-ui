import {
  CircleAlert,
  CircleHelp,
  Info,
  ShieldAlert,
  TriangleAlert,
  type LucideIcon,
} from "lucide-react"
import type { ClusterOverview, SeverityTotals } from "../api/client"
import {
  SEVERITIES,
  severityBadge,
  severityCard,
  severityColumn,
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
  unknown: CircleHelp,
}

function SeverityIcon({ severity }: { severity: FindingSeverity }) {
  const Icon = ICONS[severity]
  return <Icon className={cn("h-5 w-5", severityText(severity))} />
}

/**
 * Totals cover every report type and count an image once per container, so each says how many are
 * vulnerabilities, and how many of those remain and can be fixed with every image counted once.
 */
export function SeverityCards({ overview }: { overview: ClusterOverview }) {
  const { severity_totals: totals, scan_types_breakdown: types, images } = overview
  const vulnerabilities = (severity: FindingSeverity) =>
    Object.entries(types)
      .filter(([type]) => type.includes("vulnerabilityreports"))
      .reduce((sum, [, counts]) => sum + counts[severity], 0)
  return (
    <div className="grid grid-cols-2 gap-4 lg:grid-cols-5">
      {SEVERITIES.map((severity) => (
        <Card
          key={severity}
          className={cn(severityCard(severity), "last:col-span-2 lg:last:col-span-1")}
        >
          <CardHeader className="flex-row items-center justify-between space-y-0 pb-2">
            <CardTitle className="text-sm font-medium capitalize">{severity}</CardTitle>
            <SeverityIcon severity={severity} />
          </CardHeader>
          <CardContent>
            <div className={cn("text-2xl font-bold tabular-nums", severityText(severity))}>
              {totals[severity].toLocaleString()}
            </div>
            <p className="text-xs">{vulnerabilities(severity).toLocaleString()} vulnerabilities</p>
            {images.count > 0 && (
              <p className="text-xs">
                {images[severity].toLocaleString()} in {images.count.toLocaleString()} images
              </p>
            )}
            {images.fixable[severity] > 0 && (
              <p className="text-xs">{images.fixable[severity].toLocaleString()} fixable</p>
            )}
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

interface SeverityColumnsProps {
  severities?: FindingSeverity[]
}

export function SeverityHeads({ severities = SEVERITIES }: SeverityColumnsProps) {
  return severities.map((severity) => (
    <TableHead key={severity} className={cn(severityColumn(severity), "capitalize")}>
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
      <TableCell key={severity} className={cn(severityColumn(severity), "tabular-nums")}>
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

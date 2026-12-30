import {
  AlertCircle,
  AlertTriangle,
  CheckCircle2,
  Info,
  Shield,
  type LucideIcon,
} from "lucide-react"
import type { SeverityTotals } from "../../api/client"
import {
  SEVERITIES,
  severityColumn,
  type FindingSeverity,
  getSeverityBadgeColor,
  getSeverityColor,
  getSeverityDotColor,
} from "@/lib/severity"
import { cn } from "@/lib/utils"

const SHORT_LABELS: Record<FindingSeverity, string> = {
  critical: "CRIT",
  high: "HIGH",
  medium: "MED",
  low: "LOW",
}

const CARDS: Record<FindingSeverity, { icon: LucideIcon; color: string; surface: string }> = {
  critical: { icon: Shield, color: "text-red-500", surface: "border-red-500/20 bg-red-500/10" },
  high: {
    icon: AlertTriangle,
    color: "text-orange-500",
    surface: "border-orange-500/20 bg-orange-500/10",
  },
  medium: {
    icon: AlertCircle,
    color: "text-yellow-500",
    surface: "border-yellow-500/20 bg-yellow-500/10",
  },
  low: { icon: Info, color: "text-blue-500", surface: "border-blue-500/20 bg-blue-500/10" },
}

export function SeverityCards({ totals }: { totals: SeverityTotals }) {
  return (
    <div className="grid grid-cols-2 gap-4 lg:grid-cols-4">
      {SEVERITIES.map((severity) => {
        const { icon: Icon, color, surface } = CARDS[severity]
        return (
          <div
            key={severity}
            className={cn("flex items-center justify-between rounded-2xl border p-4", surface)}
          >
            <div>
              <p className="text-xs font-semibold uppercase tracking-wider text-muted-foreground">
                {severity}
              </p>
              <p className={cn("mt-1 text-3xl font-bold tracking-tight", color)}>
                {totals[severity].toLocaleString()}
              </p>
            </div>
            <div className="hidden rounded-xl border bg-background/50 p-2.5 sm:block">
              <Icon className={cn("h-6 w-6", color)} />
            </div>
          </div>
        )
      })}
    </div>
  )
}

export function SeverityBadges({ counts }: { counts: Partial<SeverityTotals> }) {
  const present = SEVERITIES.filter((severity) => (counts[severity] ?? 0) > 0)
  if (present.length === 0) {
    return (
      <span className="inline-flex items-center gap-1 text-xs font-medium text-emerald-600 dark:text-emerald-400">
        <CheckCircle2 className="h-3.5 w-3.5" />
        Clean
      </span>
    )
  }
  return (
    <span className="inline-flex flex-wrap items-center gap-1.5">
      {present.map((severity) => (
        <span
          key={severity}
          className={cn(
            "inline-flex items-center gap-1 rounded-full px-1.5 py-0.5 text-xs font-medium",
            getSeverityBadgeColor(severity),
          )}
        >
          <span className={cn("h-1.5 w-1.5 rounded-full", getSeverityDotColor(severity))} />
          {counts[severity]?.toLocaleString()}
          <span className="text-[9px] font-bold opacity-75">{SHORT_LABELS[severity]}</span>
        </span>
      ))}
    </span>
  )
}

const compact = new Intl.NumberFormat("en", { notation: "compact", maximumFractionDigits: 1 })

/** Critical and high as coloured numbers, for places where colour is enough. */
export function SeverityCounts({ counts }: { counts: SeverityTotals }) {
  const present = (["critical", "high"] as const).filter((severity) => counts[severity] > 0)
  if (present.length === 0) return null
  return (
    <span className="flex gap-1.5 text-xs font-semibold tabular-nums">
      {present.map((severity) => (
        <span
          key={severity}
          title={`${counts[severity].toLocaleString()} ${severity}`}
          className={getSeverityColor(severity)}
        >
          {compact.format(counts[severity])}
        </span>
      ))}
    </span>
  )
}

/** A count is undefined for reports that list no findings, such as an SBOM. */
export function SeverityCell({ severity, count }: { severity: FindingSeverity; count?: number }) {
  return (
    <span className={cn(severityColumn(severity), "text-xs tabular-nums")}>
      {count ? (
        <span
          className={cn(
            "inline-block min-w-8 rounded-full px-2 py-0.5 font-semibold",
            getSeverityBadgeColor(severity),
          )}
        >
          {compact.format(count)}
        </span>
      ) : (
        <span className="text-muted-foreground/50">{count}</span>
      )}
    </span>
  )
}

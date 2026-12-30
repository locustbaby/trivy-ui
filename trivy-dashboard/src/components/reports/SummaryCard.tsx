interface SummaryCardProps {
  summary: {
    criticalCount?: number
    highCount?: number
    mediumCount?: number
    lowCount?: number
    noneCount?: number
    unknownCount?: number
    componentsCount?: number
    dependenciesCount?: number
  }
}

export function SummaryCard({ summary }: SummaryCardProps) {
  const hasAnyCount =
    (summary.criticalCount ?? 0) > 0 ||
    (summary.highCount ?? 0) > 0 ||
    (summary.mediumCount ?? 0) > 0 ||
    (summary.lowCount ?? 0) > 0 ||
    (summary.noneCount ?? 0) > 0 ||
    (summary.unknownCount ?? 0) > 0

  // SBOM reports count what is in the image instead of findings.
  const inventory = [
    { label: "Components", count: summary.componentsCount },
    { label: "Dependencies", count: summary.dependenciesCount },
  ].filter((item) => typeof item.count === "number")

  // Only a summary that counts severities can say that there are no findings.
  const isClean = !hasAnyCount && typeof summary.criticalCount === "number"

  if (!hasAnyCount && !isClean && inventory.length === 0) {
    return null
  }

  return (
    <div className="rounded-lg border bg-card p-3">
      <div className="flex flex-wrap items-center gap-3">
        <span className="text-sm font-medium text-muted-foreground">Summary:</span>
        {isClean && (
          <span className="text-sm font-medium text-green-600 dark:text-green-400">
            No findings
          </span>
        )}
        {inventory.map(({ label, count }) => (
          <div key={label} className="flex items-center gap-1.5 rounded bg-muted px-2 py-1">
            <span className="text-sm font-bold">{count}</span>
            <span className="text-xs text-muted-foreground">{label}</span>
          </div>
        ))}
        {(summary.criticalCount ?? 0) > 0 && (
          <div className="flex items-center gap-1.5 rounded bg-red-50 px-2 py-1 dark:bg-red-950/30">
            <span className="severity-pulse h-2 w-2 rounded-full bg-red-500" />
            <span className="text-sm font-bold text-red-600 dark:text-red-400">
              {summary.criticalCount}
            </span>
            <span className="text-xs text-muted-foreground">Critical</span>
          </div>
        )}
        {(summary.highCount ?? 0) > 0 && (
          <div className="flex items-center gap-1.5 rounded bg-orange-50 px-2 py-1 dark:bg-orange-950/30">
            <span className="h-2 w-2 rounded-full bg-orange-500" />
            <span className="text-sm font-bold text-orange-600 dark:text-orange-400">
              {summary.highCount}
            </span>
            <span className="text-xs text-muted-foreground">High</span>
          </div>
        )}
        {(summary.mediumCount ?? 0) > 0 && (
          <div className="flex items-center gap-1.5 rounded bg-yellow-50 px-2 py-1 dark:bg-yellow-950/30">
            <span className="h-2 w-2 rounded-full bg-yellow-500" />
            <span className="text-sm font-bold text-yellow-600 dark:text-yellow-400">
              {summary.mediumCount}
            </span>
            <span className="text-xs text-muted-foreground">Medium</span>
          </div>
        )}
        {(summary.lowCount ?? 0) > 0 && (
          <div className="flex items-center gap-1.5 rounded bg-blue-50 px-2 py-1 dark:bg-blue-950/30">
            <span className="h-2 w-2 rounded-full bg-blue-500" />
            <span className="text-sm font-bold text-blue-600 dark:text-blue-400">
              {summary.lowCount}
            </span>
            <span className="text-xs text-muted-foreground">Low</span>
          </div>
        )}
        {(summary.unknownCount ?? 0) > 0 && (
          <div className="flex items-center gap-1.5 rounded bg-muted px-2 py-1">
            <span className="h-2 w-2 rounded-full bg-gray-400" />
            <span className="text-sm font-bold">{summary.unknownCount}</span>
            <span className="text-xs text-muted-foreground">Unknown</span>
          </div>
        )}
        {(summary.noneCount ?? 0) > 0 && (
          <div className="flex items-center gap-1.5 rounded bg-green-50 px-2 py-1 dark:bg-green-950/30">
            <span className="h-2 w-2 rounded-full bg-green-500" />
            <span className="text-sm font-bold text-green-600 dark:text-green-400">
              {summary.noneCount}
            </span>
            <span className="text-xs text-muted-foreground">None</span>
          </div>
        )}
      </div>
    </div>
  )
}

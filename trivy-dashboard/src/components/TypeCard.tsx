import type { TypeBreakdown } from "../api/client"
import { reportTypeStyle } from "../lib/reportTypes"
import { cn } from "../lib/utils"
import { SeverityGrid } from "./ui/severity"
import { TypeIcon } from "./ui/type-icon"

interface TypeCardProps {
  type: string
  stats?: TypeBreakdown
  selected: boolean
  onClick: () => void
}

function describe(type: string, stats: TypeBreakdown): string {
  if (stats.scanned === 0) return "No reports"
  if (type.includes("sbom")) return `${stats.scanned.toLocaleString()} reports`
  if (stats.failed === 0) return `${stats.scanned.toLocaleString()} reports, all clean`
  return `${stats.failed.toLocaleString()} of ${stats.scanned.toLocaleString()} with issues`
}

export function TypeCard({ type, stats, selected, onClick }: TypeCardProps) {
  return (
    <button
      type="button"
      onClick={onClick}
      aria-pressed={selected}
      className={cn(
        "flex min-h-28 flex-col justify-between gap-3 rounded-2xl border bg-card p-3.5 text-left shadow-sm transition-all hover:border-primary/40 hover:shadow-md",
        selected && "border-primary bg-primary/5 ring-1 ring-primary",
        stats?.scanned === 0 && "opacity-60",
      )}
    >
      <span className="flex min-w-0 items-center gap-2.5">
        <TypeIcon type={type} className="p-2" />
        <span className="min-w-0">
          <span className="block truncate text-sm font-semibold">
            {reportTypeStyle(type).title}
          </span>
          <span className="block truncate text-xs text-muted-foreground">
            {stats ? describe(type, stats) : "Loading..."}
          </span>
        </span>
      </span>
      {stats && stats.scanned > 0 && !type.includes("sbom") && <SeverityGrid counts={stats} />}
    </button>
  )
}

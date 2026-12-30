import { reportTypeStyle } from "@/lib/reportTypes"
import { cn } from "@/lib/utils"

export function TypeIcon({ type, className }: { type: string; className?: string }) {
  const { icon: Icon, color, background } = reportTypeStyle(type)
  return (
    <span className={cn("inline-flex shrink-0 rounded-lg p-1.5", background, className)}>
      <Icon className={cn("h-4 w-4", color)} />
    </span>
  )
}

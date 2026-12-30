import { reportTypeStyle } from "@/lib/reportTypes"

export function TypeIcon({ type }: { type: string }) {
  const { icon: Icon } = reportTypeStyle(type)
  return (
    <span className="inline-flex shrink-0 rounded-md bg-primary/10 p-1.5 text-primary">
      <Icon className="h-4 w-4" />
    </span>
  )
}

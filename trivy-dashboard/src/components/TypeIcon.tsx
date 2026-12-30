import { reportTypeStyle } from "@/lib/reportTypes"

export function TypeIcon({ type }: { type: string }) {
  const { icon: Icon } = reportTypeStyle(type)
  return <Icon className="h-4 w-4 shrink-0 text-muted-foreground" />
}

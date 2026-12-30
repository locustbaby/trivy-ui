import { ArrowDown, ArrowUp } from "lucide-react"
import type { ReportSort, SortKey } from "../api/client"
import { cn } from "../lib/utils"
import { Button } from "./ui/button"
import { TableHead } from "./ui/table"

interface SortHeadProps {
  column: SortKey
  sort: ReportSort
  onSort: (sort: ReportSort) => void
  className?: string
}

export function SortHead({ column, sort, onSort, className }: SortHeadProps) {
  const active = sort.by === column
  const Arrow = sort.ascending ? ArrowUp : ArrowDown
  return (
    <TableHead
      aria-sort={active ? (sort.ascending ? "ascending" : "descending") : undefined}
      className={cn(className, "px-0 md:min-w-24")}
    >
      <Button
        variant="ghost"
        size="sm"
        className={cn("gap-1 px-2 text-sm capitalize", active && "text-foreground")}
        onClick={() => onSort({ by: column, ascending: active && !sort.ascending })}
      >
        {column}
        {active && <Arrow />}
      </Button>
    </TableHead>
  )
}

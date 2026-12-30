import type { ReactNode } from "react"
import { Button } from "./ui/button"
import { TableCell, TableRow } from "./ui/table"

interface LinkRowProps {
  title: ReactNode
  detail?: ReactNode
  icon?: ReactNode
  /** The full name, where the title is shortened. */
  hint?: string
  onClick: () => void
  children?: ReactNode
}

/** A table row that opens a page: its button covers the whole row. */
export function LinkRow({ title, detail, icon, hint, onClick, children }: LinkRowProps) {
  return (
    <TableRow className="relative">
      <TableCell className="w-full max-w-0">
        <div className="flex items-center gap-3">
          {icon}
          <div className="min-w-0 flex-1">
            <Button
              variant="link"
              title={hint}
              onClick={onClick}
              className="block h-auto max-w-full truncate p-0 text-left text-foreground after:absolute after:inset-0"
            >
              {title}
            </Button>
            {detail && <div className="truncate text-xs text-muted-foreground">{detail}</div>}
          </div>
        </div>
      </TableCell>
      {children}
    </TableRow>
  )
}

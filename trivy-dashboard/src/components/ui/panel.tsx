import type { ReactNode } from "react"
import { ChevronRight, type LucideIcon } from "lucide-react"
import { cn } from "@/lib/utils"

interface PanelProps {
  title: string
  icon?: LucideIcon
  detail?: ReactNode
  className?: string
  children: ReactNode
}

export function Panel({ title, icon: Icon, detail, className, children }: PanelProps) {
  return (
    <section className={cn("flex flex-col rounded-2xl border bg-card p-5 shadow-sm", className)}>
      <header className="mb-4 flex items-center justify-between gap-3">
        <h3 className="flex items-center gap-2 text-base font-semibold">
          {Icon && <Icon className="h-4 w-4 text-primary" />}
          {title}
        </h3>
        {detail && <span className="text-xs text-muted-foreground">{detail}</span>}
      </header>
      {children}
    </section>
  )
}

interface PanelRowProps {
  title: string
  detail?: string
  onClick: () => void
  children?: ReactNode
}

/** A selectable row inside a panel, with counts or badges at its end. */
export function PanelRow({ title, detail, onClick, children }: PanelRowProps) {
  return (
    <button
      type="button"
      onClick={onClick}
      className="group flex w-full items-center justify-between gap-3 rounded-xl border bg-background/40 p-3 text-left transition-colors hover:bg-muted/50"
    >
      <span className="min-w-0">
        <span className="block truncate text-sm font-semibold transition-colors group-hover:text-primary">
          {title}
        </span>
        {detail && <span className="block truncate text-xs text-muted-foreground">{detail}</span>}
      </span>
      <span className="flex shrink-0 items-center gap-1.5">
        {children}
        <RowChevron />
      </span>
    </button>
  )
}

export function RowChevron() {
  return (
    <ChevronRight className="h-4 w-4 text-muted-foreground/30 transition-all group-hover:translate-x-0.5 group-hover:text-primary" />
  )
}

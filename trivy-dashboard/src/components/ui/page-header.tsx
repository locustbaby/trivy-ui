import type { ReactNode } from "react"

interface PageHeaderProps {
  title: string
  detail?: string
  children?: ReactNode
}

export function PageHeader({ title, detail, children }: PageHeaderProps) {
  return (
    <header className="flex flex-wrap items-end justify-between gap-4">
      <div className="flex min-w-0 flex-wrap items-end gap-x-4 gap-y-1">
        <h1 className="text-gradient break-words text-3xl font-bold">{title}</h1>
        {detail && <p className="pb-1 text-sm text-muted-foreground">{detail}</p>}
      </div>
      {children}
    </header>
  )
}

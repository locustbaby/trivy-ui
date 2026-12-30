import type { ReactNode } from "react"
import { ThemeToggle } from "./ThemeToggle"
import { Separator } from "./ui/separator"
import { SidebarTrigger } from "./ui/sidebar"

export function PageHeader({ title, children }: { title: string; children?: ReactNode }) {
  return (
    <header className="sticky top-0 z-20 flex h-14 shrink-0 items-center gap-2 border-b bg-background px-4">
      <SidebarTrigger className="-ml-1" />
      <Separator orientation="vertical" className="mr-2 h-4" />
      <h1 className="min-w-0 flex-1 truncate font-semibold" title={title}>
        {title}
      </h1>
      {children}
      <ThemeToggle />
    </header>
  )
}

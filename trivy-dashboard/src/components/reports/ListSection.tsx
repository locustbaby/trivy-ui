import { useState, type ReactNode } from "react"
import { Search, type LucideIcon } from "lucide-react"
import { Panel } from "../ui/panel"

/** An SBOM can list thousands of components; the search covers all of them. */
const MAX_ROWS = 200

export interface ListItem {
  title: string
  detail?: string
  badge?: ReactNode
}

interface ListSectionProps {
  title: string
  icon: LucideIcon
  items: ListItem[]
}

export function ListSection({ title, icon, items }: ListSectionProps) {
  const [search, setSearch] = useState("")
  const query = search.trim().toLowerCase()
  const matches = query
    ? items.filter((item) => `${item.title} ${item.detail ?? ""}`.toLowerCase().includes(query))
    : items
  const hidden = matches.length - MAX_ROWS

  return (
    <Panel
      title={title}
      icon={icon}
      detail={`${matches.length.toLocaleString()} / ${items.length.toLocaleString()}`}
    >
      <div className="relative mb-3">
        <Search className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-muted-foreground" />
        <input
          type="text"
          aria-label={`Search ${title.toLowerCase()}`}
          placeholder="Search"
          value={search}
          onChange={(event) => setSearch(event.target.value)}
          className="h-9 w-full rounded-lg border border-input bg-background pl-9 pr-4 text-sm focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary/50"
        />
      </div>
      <ul className="scrollbar-thin max-h-[500px] divide-y overflow-y-auto pr-1">
        {matches.slice(0, MAX_ROWS).map((item, index) => (
          <li key={index} className="flex items-center justify-between gap-4 py-2.5 text-left">
            <div className="min-w-0">
              <p className="break-words text-sm font-medium">{item.title}</p>
              {item.detail && (
                <p className="break-all text-xs text-muted-foreground">{item.detail}</p>
              )}
            </div>
            {item.badge && <div className="shrink-0 text-xs">{item.badge}</div>}
          </li>
        ))}
      </ul>
      {hidden > 0 && (
        <p className="pt-3 text-center text-xs text-muted-foreground">
          {hidden.toLocaleString()} more, use the search to find them
        </p>
      )}
    </Panel>
  )
}

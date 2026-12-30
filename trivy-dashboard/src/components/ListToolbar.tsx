import type { ReactNode } from "react"
import { Download } from "lucide-react"
import { SearchInput } from "./SearchInput"
import { Button } from "./ui/button"

interface ListToolbarProps {
  label: string
  search: string
  onSearch: (search: string) => void
  /** Every row that matches, not only those loaded so far. */
  csvUrl: string
  children?: ReactNode
}

export function ListToolbar({ label, search, onSearch, csvUrl, children }: ListToolbarProps) {
  return (
    <div className="flex flex-col gap-2 lg:flex-row lg:justify-between">
      <div className="flex min-w-0 flex-wrap gap-2">{children}</div>
      <div className="flex gap-2">
        <SearchInput
          label={`Search ${label}`}
          value={search}
          onChange={onSearch}
          className="flex-1 lg:w-64 lg:flex-none"
        />
        <Button variant="outline" asChild>
          <a href={csvUrl} download>
            <Download />
            CSV
          </a>
        </Button>
      </div>
    </div>
  )
}

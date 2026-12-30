import { useCallback, useMemo, useRef, useState } from "react"
import { groupRank, PASSED, type Findings } from "../../lib/findings"
import { getSeverityDotColor } from "../../lib/severity"
import { cn } from "../../lib/utils"
import { FilterChips } from "../ui/filter-chips"
import { LoadMore } from "../ui/load-more"
import { SearchInput } from "../ui/search-input"
import { EmptyState } from "../ui/state"
import { FindingRow } from "./FindingRow"

/** A report can hold thousands of entries; the rest follows while scrolling. */
const PAGE = 100

export function FindingsList({ label, items, empty }: Findings) {
  const [search, setSearch] = useState("")
  const [groups, setGroups] = useState<string[]>([])
  const [allOpen, setAllOpen] = useState(false)
  // Rows that differ from the rest.
  const [toggled, setToggled] = useState<ReadonlySet<string>>(new Set())
  const [limit, setLimit] = useState(PAGE)

  const options = useMemo(() => {
    const counts = new Map<string, number>()
    for (const { group } of items) counts.set(group, (counts.get(group) ?? 0) + 1)
    return [...counts]
      .sort(([a], [b]) => groupRank(a) - groupRank(b) || a.localeCompare(b))
      .map(([group, count]) => ({
        value: group,
        content: (
          <>
            <span
              className={cn(
                "h-2 w-2 shrink-0 rounded-full",
                group === PASSED ? "bg-emerald-500" : getSeverityDotColor(group),
              )}
            />
            <span className="truncate capitalize">{group.replace(/-/g, " ")}</span>
            <span className="tabular-nums text-muted-foreground">{count.toLocaleString()}</span>
          </>
        ),
      }))
  }, [items])

  const matches = useMemo(() => {
    const query = search.trim().toLowerCase()
    return items.filter(
      (item) =>
        (groups.length === 0 || groups.includes(item.group)) &&
        (!query ||
          [item.title, item.subtitle, ...item.details.flatMap(({ value }) => value)]
            .join("\n")
            .toLowerCase()
            .includes(query)),
    )
  }, [items, groups, search])

  const section = useRef<HTMLElement>(null)
  const toolbar = useRef<HTMLDivElement>(null)
  /** A new selection starts at its first entry, also when the toolbar is pinned far down the list. */
  const restart = () => {
    setLimit(PAGE)
    const top = section.current?.getBoundingClientRect().top ?? 0
    if (top < (toolbar.current?.getBoundingClientRect().top ?? 0)) section.current?.scrollIntoView()
  }

  const showMore = useCallback(() => setLimit((current) => current + PAGE), [])
  const toggle = useCallback(
    (key: string) =>
      setToggled((current) => {
        const next = new Set(current)
        if (!next.delete(key)) next.add(key)
        return next
      }),
    [],
  )
  const toggleAll = () => {
    setAllOpen(!allOpen)
    setToggled(new Set())
  }

  if (items.length === 0) return <EmptyState>{empty ?? `No ${label} in this report`}</EmptyState>

  return (
    <section ref={section} aria-label={label}>
      <div
        ref={toolbar}
        className="sticky -top-4 z-10 -mx-4 flex flex-col gap-3 bg-card px-4 py-3 sm:-top-5 sm:-mx-5 sm:px-5 lg:flex-row-reverse lg:items-center lg:justify-between"
      >
        <SearchInput
          label={`Search ${label}`}
          value={search}
          onChange={(value) => {
            setSearch(value)
            restart()
          }}
          className="lg:w-64 lg:shrink-0"
        />
        <FilterChips
          label={`Filter ${label}`}
          options={options}
          selected={groups}
          onChange={(selected) => {
            setGroups(selected)
            restart()
          }}
        />
      </div>
      {matches.length === 0 ? (
        <EmptyState>{`No ${label} match this selection`}</EmptyState>
      ) : (
        <div className="overflow-hidden rounded-2xl border bg-card shadow-sm">
          <div className="flex items-center justify-between border-b px-4 py-2 text-xs font-medium text-muted-foreground">
            {matches.length === items.length
              ? `${items.length.toLocaleString()} ${label}`
              : `${matches.length.toLocaleString()} of ${items.length.toLocaleString()} ${label}`}
            <button
              type="button"
              onClick={toggleAll}
              className="rounded-md px-1.5 py-0.5 outline-none hover:text-foreground focus-visible:ring-2 focus-visible:ring-primary/50"
            >
              {allOpen ? "Collapse all" : "Expand all"}
            </button>
          </div>
          <ul className="divide-y">
            {matches.slice(0, limit).map((finding) => (
              <FindingRow
                key={finding.key}
                finding={finding}
                open={allOpen !== toggled.has(finding.key)}
                onToggle={toggle}
              />
            ))}
          </ul>
          {matches.length > limit && <LoadMore key={limit} onVisible={showMore} />}
        </div>
      )}
    </section>
  )
}

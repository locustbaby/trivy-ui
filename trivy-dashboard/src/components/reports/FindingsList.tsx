import { useCallback, useMemo, useRef, useState } from "react"
import { Wrench } from "lucide-react"
import { groupRank, type Findings } from "../../lib/findings"
import { severityText } from "../../lib/severity"
import { cn, PRESSED } from "../../lib/utils"
import { FilterGroup } from "../FilterGroup"
import { LoadMore } from "../LoadMore"
import { SearchInput } from "../SearchInput"
import { EmptyState } from "../States"
import { Accordion } from "../ui/accordion"
import { Button } from "../ui/button"
import { Toggle } from "../ui/toggle"
import { FindingItem } from "./FindingItem"

/** A report can hold thousands of entries; the rest follows while scrolling. */
const PAGE = 100

export function FindingsList({
  label,
  items,
  empty,
  initialSearch = "",
}: Findings & { initialSearch?: string }) {
  const [search, setSearch] = useState(initialSearch)
  const [groups, setGroups] = useState<string[]>([])
  const [fixableOnly, setFixableOnly] = useState(false)
  const [open, setOpen] = useState<string[]>([])
  const [limit, setLimit] = useState(PAGE)

  const options = useMemo(() => {
    const counts = new Map<string, number>()
    for (const { group } of items) counts.set(group, (counts.get(group) ?? 0) + 1)
    return [...counts].sort(([a], [b]) => groupRank(a) - groupRank(b) || a.localeCompare(b))
  }, [items])

  const fixable = useMemo(() => items.filter((item) => item.fixable).length, [items])

  const matches = useMemo(() => {
    const query = search.trim().toLowerCase()
    return items.filter(
      (item) =>
        (groups.length === 0 || groups.includes(item.group)) &&
        (!fixableOnly || item.fixable) &&
        (!query ||
          [item.title, item.subtitle, ...item.details.flatMap(({ value }) => value)]
            .join("\n")
            .toLowerCase()
            .includes(query)),
    )
  }, [items, groups, fixableOnly, search])

  const section = useRef<HTMLElement>(null)
  const toolbar = useRef<HTMLDivElement>(null)
  /** A new selection starts at its first entry, also when the toolbar is pinned far down the list. */
  const restart = () => {
    setLimit(PAGE)
    const top = section.current?.getBoundingClientRect().top ?? 0
    if (top < (toolbar.current?.getBoundingClientRect().top ?? 0)) section.current?.scrollIntoView()
  }

  const showMore = useCallback(() => setLimit((current) => current + PAGE), [])
  const allOpen = open.length === items.length

  if (items.length === 0) return <EmptyState>{empty ?? `No ${label} in this report`}</EmptyState>

  return (
    <section ref={section} aria-label={label}>
      <div
        ref={toolbar}
        className="sticky -top-4 z-10 -mx-4 flex flex-col gap-2 bg-background px-4 py-3 sm:-top-6 sm:-mx-6 sm:px-6 lg:flex-row-reverse lg:items-start lg:justify-between"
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
        <div className="flex flex-wrap gap-2">
          <FilterGroup
            label={`Filter ${label}`}
            options={options.map(([group, count]) => ({
              value: group,
              content: (
                <>
                  <span className="capitalize">{group.replace(/-/g, " ")}</span>
                  <span className={cn("text-xs tabular-nums", severityText(group))}>
                    {count.toLocaleString()}
                  </span>
                </>
              ),
            }))}
            selected={groups}
            onChange={(selected) => {
              setGroups(selected)
              restart()
            }}
          />
          {fixable > 0 && (
            <Toggle
              variant="outline"
              className={cn("px-3", PRESSED)}
              pressed={fixableOnly}
              onPressedChange={(pressed) => {
                setFixableOnly(pressed)
                restart()
              }}
            >
              <Wrench />
              Fixable
              <span className="text-xs tabular-nums">{fixable.toLocaleString()}</span>
            </Toggle>
          )}
        </div>
      </div>
      {matches.length === 0 ? (
        <EmptyState>{`No ${label} match this selection`}</EmptyState>
      ) : (
        <>
          <div className="flex items-center justify-between border-b text-sm text-muted-foreground">
            {matches.length === items.length
              ? `${items.length.toLocaleString()} ${label}`
              : `${matches.length.toLocaleString()} of ${items.length.toLocaleString()} ${label}`}
            <Button
              variant="ghost"
              size="sm"
              onClick={() => setOpen(allOpen ? [] : items.map(({ key }) => key))}
            >
              {allOpen ? "Collapse all" : "Expand all"}
            </Button>
          </div>
          <Accordion type="multiple" value={open} onValueChange={setOpen}>
            {matches.slice(0, limit).map((finding) => (
              <FindingItem key={finding.key} finding={finding} />
            ))}
          </Accordion>
          {matches.length > limit && <LoadMore key={limit} onVisible={showMore} />}
        </>
      )}
    </section>
  )
}

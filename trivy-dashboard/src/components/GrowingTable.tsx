import { useCallback, type ReactNode } from "react"
import type { UseInfiniteQueryResult, InfiniteData } from "@tanstack/react-query"
import type { PaginatedResponse } from "../api/client"
import { cn } from "../lib/utils"
import { LoadMore } from "./LoadMore"
import { EmptyState, ErrorState, LoadingState } from "./States"
import { Card } from "./ui/card"
import { Table, TableBody, TableHead, TableHeader, TableRow } from "./ui/table"

interface GrowingTableProps<T> {
  /** What the rows are, in plural. */
  label: string
  list: UseInfiniteQueryResult<InfiniteData<PaginatedResponse<T>>>
  heads: ReactNode
  rowKey: (item: T) => string
  row: (item: T) => ReactNode
}

/** A table that loads its next rows while it is scrolled. */
export function GrowingTable<T>({ label, list, heads, rowKey, row }: GrowingTableProps<T>) {
  const { data, error, refetch, isPlaceholderData, isFetchingNextPage, fetchNextPage } = list
  const loadMore = useCallback(() => void fetchNextPage(), [fetchNextPage])
  if (!data) {
    return error ? (
      <ErrorState message={error.message} onRetry={() => void refetch()} />
    ) : (
      <LoadingState />
    )
  }
  const { total } = data.pages[0]
  if (total === 0) return <EmptyState>{`No ${label} match this selection`}</EmptyState>

  // A row that moved between pages while they were read appears once.
  const items = new Map(data.pages.flatMap((page) => page.data).map((item) => [rowKey(item), item]))
  return (
    <Card
      className={cn(
        "p-2 transition-opacity [&>div]:overflow-visible",
        isPlaceholderData && "opacity-50",
      )}
    >
      <Table>
        <TableHeader className="sticky top-14 z-10 bg-card shadow-sm">
          <TableRow>
            <TableHead>{`${total.toLocaleString()} ${label}`}</TableHead>
            {heads}
          </TableRow>
        </TableHeader>
        <TableBody>{[...items.values()].map(row)}</TableBody>
      </Table>
      {list.hasNextPage && (
        <LoadMore onVisible={isFetchingNextPage || isPlaceholderData ? undefined : loadMore} />
      )}
    </Card>
  )
}

import { useInfiniteQuery } from "@tanstack/react-query"
import { api, type ImageSummary } from "../api/client"
import { queries } from "../lib/queries"
import { SEVERITIES } from "../lib/severity"
import { useSearchText } from "../lib/useSearchText"
import type { useView, View } from "../lib/useView"
import { timeAgo } from "../lib/utils"
import { GrowingTable } from "./GrowingTable"
import { LinkRow } from "./LinkRow"
import { ListToolbar } from "./ListToolbar"
import { SeverityCells, SeverityHeads } from "./Severity"
import { TableCell, TableHead } from "./ui/table"

const WIDE = "hidden w-28 whitespace-nowrap text-right text-muted-foreground lg:table-cell"

const fixableCount = ({ fixable }: ImageSummary) =>
  SEVERITIES.reduce((sum, severity) => sum + fixable[severity], 0)

interface ImagesPageProps {
  view: View
  onUpdate: ReturnType<typeof useView>["update"]
}

export function ImagesPage({ view, onUpdate }: ImagesPageProps) {
  const [search, setSearch] = useSearchText(view.search, onUpdate)
  const query = { cluster: view.cluster, search: view.search }
  const list = useInfiniteQuery(queries.images(query))

  return (
    <>
      <ListToolbar
        label="images"
        search={search}
        onSearch={setSearch}
        csvUrl={api.imagesCsvUrl(query)}
      />
      <GrowingTable
        label="images"
        list={list}
        heads={
          <>
            <SeverityHeads />
            <TableHead className={WIDE}>Fixable</TableHead>
            <TableHead className={WIDE}>Scanned</TableHead>
          </>
        }
        rowKey={({ image, digest }) => digest || image}
        row={(item) => (
          <LinkRow
            key={item.digest || item.image}
            title={item.name || item.image}
            hint={item.image}
            detail={[!view.cluster && item.clusters.join(", "), item.used_by?.join(", ")]
              .filter(Boolean)
              .join(" · ")}
            onClick={() => onUpdate({ report: item.report })}
          >
            <SeverityCells counts={item} />
            <TableCell className={WIDE}>{fixableCount(item).toLocaleString()}</TableCell>
            <TableCell
              className={WIDE}
              title={item.scanned_at && new Date(item.scanned_at).toLocaleString()}
            >
              {item.scanned_at && timeAgo(item.scanned_at)}
            </TableCell>
          </LinkRow>
        )}
      />
    </>
  )
}

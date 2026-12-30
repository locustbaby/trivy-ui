import { useInfiniteQuery } from "@tanstack/react-query"
import { Wrench } from "lucide-react"
import { api } from "../api/client"
import { queries } from "../lib/queries"
import { SEVERITIES, severityBadge, severityText } from "../lib/severity"
import { useSearchText } from "../lib/useSearchText"
import type { useView, View } from "../lib/useView"
import { cn, PRESSED } from "../lib/utils"
import { FilterGroup } from "./FilterGroup"
import { GrowingTable } from "./GrowingTable"
import { LinkRow } from "./LinkRow"
import { ListToolbar } from "./ListToolbar"
import { Badge } from "./ui/badge"
import { TableCell, TableHead } from "./ui/table"
import { Toggle } from "./ui/toggle"

const PACKAGE = "hidden min-w-48 max-w-48 truncate lg:table-cell"
const NUMBER = "hidden w-28 text-right tabular-nums md:table-cell"

interface VulnerabilitiesPageProps {
  view: View
  onUpdate: ReturnType<typeof useView>["update"]
}

export function VulnerabilitiesPage({ view, onUpdate }: VulnerabilitiesPageProps) {
  const { cluster, severities, fixableOnly } = view
  const [search, setSearch] = useSearchText(view.search, onUpdate)
  const query = { cluster, search: view.search, severities, fixableOnly }
  const list = useInfiniteQuery(queries.vulnerabilities(query))
  const counts = list.data?.pages[0].severities

  return (
    <>
      <ListToolbar
        label="vulnerabilities"
        search={search}
        onSearch={setSearch}
        csvUrl={api.vulnerabilitiesCsvUrl(query)}
      >
        <FilterGroup
          label="Severities"
          options={SEVERITIES.filter(
            (severity) => counts?.[severity] || severities.includes(severity),
          ).map((severity) => ({
            value: severity,
            content: (
              <>
                <span className="capitalize">{severity}</span>
                <span className={cn("text-xs tabular-nums", severityText(severity))}>
                  {counts?.[severity].toLocaleString()}
                </span>
              </>
            ),
          }))}
          selected={severities}
          onChange={(selected) => onUpdate({ severities: selected })}
        />
        <Toggle
          variant="outline"
          className={PRESSED}
          pressed={fixableOnly}
          onPressedChange={(pressed) => onUpdate({ fixableOnly: pressed })}
        >
          <Wrench />
          Fixable
        </Toggle>
      </ListToolbar>
      <GrowingTable
        label="vulnerabilities"
        list={list}
        heads={
          <>
            <TableHead className={PACKAGE}>Package</TableHead>
            <TableHead className="w-24 text-center">Severity</TableHead>
            <TableHead className="w-20 text-center">Fixable</TableHead>
            <TableHead className={NUMBER}>Containers</TableHead>
            <TableHead className={NUMBER}>Images</TableHead>
          </>
        }
        rowKey={({ id }) => id}
        row={({ id, title, packages, severity, fixable, containers, images }) => (
          <LinkRow
            key={id}
            title={id}
            detail={title}
            onClick={() => onUpdate({ vulnerability: id })}
          >
            <TableCell className={cn(PACKAGE, "font-mono text-xs")} title={packages.join(", ")}>
              {packages.join(", ")}
            </TableCell>
            <TableCell className="text-center">
              <Badge variant="outline" className={cn("capitalize", severityBadge(severity))}>
                {severity}
              </Badge>
            </TableCell>
            <TableCell>
              {fixable && <Wrench aria-label="Fixable" className="mx-auto size-4 text-primary" />}
            </TableCell>
            <TableCell className={NUMBER}>{containers.toLocaleString()}</TableCell>
            <TableCell className={NUMBER}>{images.toLocaleString()}</TableCell>
          </LinkRow>
        )}
      />
    </>
  )
}

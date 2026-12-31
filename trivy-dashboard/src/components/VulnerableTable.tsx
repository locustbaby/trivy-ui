import type { ReactNode } from "react"
import { useInfiniteQuery } from "@tanstack/react-query"
import { Wrench } from "lucide-react"
import type { Focus, Grouping, SeverityTotals, VulnerableQuery } from "../api/client"
import { queries } from "../lib/queries"
import { SEVERITIES, severityBadge, type FindingSeverity } from "../lib/severity"
import { cn } from "../lib/utils"
import { GrowingTable } from "./GrowingTable"
import { LinkRow } from "./LinkRow"
import { SeverityCells, SeverityHeads } from "./Severity"
import { Badge } from "./ui/badge"
import { TableCell, TableHead } from "./ui/table"

const NUMBER = "hidden w-24 text-right tabular-nums md:table-cell"
const VERSION = "hidden truncate font-mono text-xs sm:table-cell"
const PACKAGE = "hidden min-w-48 max-w-48 truncate lg:table-cell"
/** The details have less room, which goes to the versions. */
const RANKED: FindingSeverity[] = ["critical", "high"]

interface VulnerableTableProps {
  query: VulnerableQuery
  onSelect: (focus: Focus) => void
}

/** Whether the list is limited to one entry of another list, so that it can name versions. */
const isNarrowed = ({ vulnerability, package: name, image }: VulnerableQuery) =>
  Boolean(vulnerability || name || image)

const byVersion = new Intl.Collator("en", { numeric: true })

interface Versions {
  installed?: string[]
  fixed?: string[]
}

/**
 * An advisory can name several versions, separated by commas. The newest comes first, since the end of a long list is
 * cut.
 */
const joinVersions = (versions: string[] = []) =>
  [...new Set(versions.flatMap((version) => version.split(", ")))]
    .sort((a, b) => byVersion.compare(b, a))
    .join(", ")

function VersionHeads() {
  return (
    <>
      <TableHead className="hidden sm:table-cell">Installed</TableHead>
      <TableHead className="hidden sm:table-cell">Fixed in</TableHead>
    </>
  )
}

function VersionCells({ installed, fixed }: Versions) {
  return (
    <>
      <TableCell title={joinVersions(installed)} className={cn(VERSION, "min-w-24 max-w-40")}>
        {joinVersions(installed)}
      </TableCell>
      <TableCell
        title={joinVersions(fixed)}
        className={cn(VERSION, "min-w-32 max-w-40 lg:min-w-56 lg:max-w-56")}
      >
        {joinVersions(fixed)}
      </TableCell>
    </>
  )
}

/** The line below a name. A narrow screen has no columns for the versions, so they take its place. */
function Detail({ children, installed, fixed }: Versions & { children: ReactNode }) {
  if (!installed) return children
  return (
    <>
      <span className="font-mono sm:hidden">
        {[joinVersions(installed), joinVersions(fixed)].filter(Boolean).join(" → ")}
      </span>
      <span className="hidden sm:inline">{children}</span>
    </>
  )
}

function CountHeads({ query }: { query: VulnerableQuery }) {
  if (query.vulnerability) return <VersionHeads />
  return isNarrowed(query) ? (
    <>
      <VersionHeads />
      <SeverityHeads severities={RANKED} />
    </>
  ) : (
    <>
      <SeverityHeads />
      <TableHead className={NUMBER}>Fixable</TableHead>
    </>
  )
}

interface CountCellsProps {
  query: VulnerableQuery
  item: SeverityTotals & { fixable: SeverityTotals; installed?: string[]; fixed?: string[] }
}

function CountCells({ query, item }: CountCellsProps) {
  if (query.vulnerability) return <VersionCells {...item} />
  return isNarrowed(query) ? (
    <>
      <VersionCells {...item} />
      <SeverityCells counts={item} severities={RANKED} />
    </>
  ) : (
    <>
      <SeverityCells counts={item} />
      <TableCell className={NUMBER}>
        {SEVERITIES.reduce((sum, severity) => sum + item.fixable[severity], 0).toLocaleString()}
      </TableCell>
    </>
  )
}

function PackageTable({ query, onSelect }: VulnerableTableProps) {
  return (
    <GrowingTable
      label="packages"
      list={useInfiniteQuery(queries.vulnerable("packages", query))}
      heads={
        <>
          <CountHeads query={query} />
          {!query.image && <TableHead className={NUMBER}>Images</TableHead>}
        </>
      }
      rowKey={({ name, type }) => `${type}/${name}`}
      row={(item) => (
        <LinkRow
          key={`${item.type}/${item.name}`}
          title={item.name}
          hint={item.name}
          detail={<Detail {...item}>{item.type}</Detail>}
          onClick={() => onSelect({ package: item.name, packageType: item.type })}
        >
          <CountCells query={query} item={item} />
          {!query.image && <TableCell className={NUMBER}>{item.images.toLocaleString()}</TableCell>}
        </LinkRow>
      )}
    />
  )
}

function ImageTable({ query, onSelect }: VulnerableTableProps) {
  return (
    <GrowingTable
      label="images"
      list={useInfiniteQuery(queries.vulnerable("images", query))}
      heads={<CountHeads query={query} />}
      rowKey={({ image }) => image}
      row={(item) => (
        <LinkRow
          key={item.image}
          title={item.name || item.image}
          hint={item.image}
          detail={
            <Detail {...item}>
              {[!query.cluster && item.clusters.join(", "), item.used_by.join(", ")]
                .filter(Boolean)
                .join(" · ")}
            </Detail>
          }
          onClick={() => onSelect({ image: item.image })}
        >
          <CountCells query={query} item={item} />
        </LinkRow>
      )}
    />
  )
}

function VulnerabilityList({ query, onSelect }: VulnerableTableProps) {
  const narrowed = isNarrowed(query)
  return (
    <GrowingTable
      label="vulnerabilities"
      list={useInfiniteQuery(queries.vulnerable("vulnerabilities", query))}
      heads={
        <>
          {!query.package && <TableHead className={PACKAGE}>Package</TableHead>}
          <TableHead className="w-24 text-center">Severity</TableHead>
          {narrowed ? (
            <VersionHeads />
          ) : (
            <TableHead className="w-20 text-center">Fixable</TableHead>
          )}
          {!query.image && <TableHead className={NUMBER}>Images</TableHead>}
        </>
      }
      rowKey={({ id }) => id}
      row={(item) => (
        <LinkRow
          key={item.id}
          title={item.id}
          detail={<Detail {...item}>{item.title}</Detail>}
          onClick={() => onSelect({ vulnerability: item.id })}
        >
          {!query.package && (
            <TableCell
              className={cn(PACKAGE, "font-mono text-xs")}
              title={item.packages.join(", ")}
            >
              {item.packages.join(", ")}
            </TableCell>
          )}
          <TableCell className="text-center">
            <Badge variant="outline" className={cn("capitalize", severityBadge(item.severity))}>
              {item.severity}
            </Badge>
          </TableCell>
          {narrowed ? (
            <VersionCells {...item} />
          ) : (
            <TableCell>
              {item.fixable && (
                <Wrench aria-label="Fixable" className="mx-auto size-4 text-primary" />
              )}
            </TableCell>
          )}
          {!query.image && <TableCell className={NUMBER}>{item.images.toLocaleString()}</TableCell>}
        </LinkRow>
      )}
    />
  )
}

const TABLES = { packages: PackageTable, vulnerabilities: VulnerabilityList, images: ImageTable }

export function VulnerableTable({
  grouping,
  ...props
}: VulnerableTableProps & { grouping: Grouping }) {
  const List = TABLES[grouping]
  return <List {...props} />
}

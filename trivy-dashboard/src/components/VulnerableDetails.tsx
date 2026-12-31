import { useState } from "react"
import { useInfiniteQuery } from "@tanstack/react-query"
import { ExternalLink, FileText, Link } from "lucide-react"
import type { Focus, Grouping, ReportRef, VulnerableQuery } from "../api/client"
import { queries } from "../lib/queries"
import { parseSafeUrl, severityBadge } from "../lib/severity"
import { cn } from "../lib/utils"
import { CopyButton } from "./CopyButton"
import { ListSwitch } from "./ListSwitch"
import { Badge } from "./ui/badge"
import { Button } from "./ui/button"
import { Dialog, DialogContent, DialogDescription, DialogTitle } from "./ui/dialog"
import { VulnerableTable } from "./VulnerableTable"

interface VulnerableDetailsProps {
  focus: Focus
  /** Absent when all clusters are searched. */
  cluster?: string
  /** The namespaces that are searched, absent for all. */
  namespace?: string
  onClose: () => void
  onSelect: (focus: Focus) => void
  onSelectReport: (report: ReportRef) => void
}

type Place = Pick<VulnerableQuery, "cluster" | "namespace">

function VulnerabilityHeader({ id, place }: { id: string; place: Place }) {
  const { data } = useInfiniteQuery(
    queries.vulnerable("vulnerabilities", { ...place, vulnerability: id }),
  )
  const item = data?.pages[0].data[0]
  const link = item?.link ? parseSafeUrl(item.link) : null
  return (
    <>
      {item && (
        <Badge variant="outline" className={cn("capitalize", severityBadge(item.severity))}>
          {item.severity}
        </Badge>
      )}
      <div className="min-w-0">
        <DialogTitle className="text-base leading-normal">
          {link ? (
            <a
              href={link.href}
              target="_blank"
              rel="noopener noreferrer"
              className="inline-flex items-center gap-1.5 hover:underline"
            >
              {id}
              <ExternalLink className="size-3.5 text-primary" />
            </a>
          ) : (
            id
          )}
        </DialogTitle>
        <DialogDescription className="truncate text-xs" title={item?.title}>
          {item?.title}
        </DialogDescription>
      </div>
    </>
  )
}

function ImageHeader({
  image,
  place,
  onSelectReport,
}: {
  image: string
  place: Place
  onSelectReport: (report: ReportRef) => void
}) {
  const { data } = useInfiniteQuery(queries.vulnerable("images", { ...place, image }))
  const item = data?.pages[0].data[0]
  const usedBy = item?.used_by.join(", ")
  return (
    <>
      <div className="min-w-0">
        <DialogTitle className="truncate text-base leading-normal" title={image}>
          {item?.name || image}
        </DialogTitle>
        <DialogDescription className="truncate text-xs" title={usedBy}>
          {usedBy}
        </DialogDescription>
      </div>
      {item && (
        <Button variant="outline" size="sm" onClick={() => onSelectReport(item.report)}>
          <FileText />
          Report
        </Button>
      )}
    </>
  )
}

/** One vulnerability, package or image, with what the other two lists hold for it. */
export function VulnerableDetails({
  focus,
  cluster,
  namespace,
  onClose,
  onSelect,
  onSelectReport,
}: VulnerableDetailsProps) {
  const place = { cluster, namespace }
  const options: Grouping[] = focus.image
    ? ["packages", "vulnerabilities"]
    : focus.package
      ? ["images", "vulnerabilities"]
      : ["images", "packages"]
  const [grouping, setGrouping] = useState(options[0])
  // The dialog opens from the URL, so it has no trigger of its own to return the focus to.
  const [opener] = useState(() => document.activeElement)

  return (
    <Dialog open onOpenChange={(open) => !open && onClose()}>
      <DialogContent
        onCloseAutoFocus={(event) => {
          event.preventDefault()
          if (opener instanceof HTMLElement) opener.focus({ preventScroll: true })
        }}
        className="flex h-dvh max-w-5xl flex-col gap-0 overflow-hidden p-0 sm:h-[90vh]"
      >
        <header className="flex shrink-0 items-center gap-3 border-b py-3 pl-4 pr-12 sm:pl-6">
          {focus.vulnerability ? (
            <VulnerabilityHeader id={focus.vulnerability} place={place} />
          ) : focus.image ? (
            <ImageHeader image={focus.image} place={place} onSelectReport={onSelectReport} />
          ) : (
            <div className="min-w-0">
              <DialogTitle className="truncate text-base leading-normal" title={focus.package}>
                {focus.package}
              </DialogTitle>
              <DialogDescription className="text-xs">{focus.packageType}</DialogDescription>
            </div>
          )}
          <CopyButton value={window.location.href} label="Copy link" icon={Link} />
        </header>
        <div className="min-h-0 flex-1 space-y-4 overflow-y-auto p-4 sm:p-6 [&_thead]:-top-4 sm:[&_thead]:-top-6">
          <ListSwitch options={options} value={grouping} onChange={setGrouping} />
          <VulnerableTable
            key={grouping}
            grouping={grouping}
            query={{ ...place, ...focus }}
            onSelect={onSelect}
          />
        </div>
      </DialogContent>
    </Dialog>
  )
}

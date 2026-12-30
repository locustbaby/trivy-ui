import { useEffect, useMemo, useState } from "react"
import { useQuery } from "@tanstack/react-query"
import { Link } from "lucide-react"
import { toast } from "sonner"
import { ApiError, type Report } from "../api/client"
import { readFindings } from "../lib/findings"
import { queries } from "../lib/queries"
import { scannedName, summarizeReport } from "../lib/reportSummary"
import { reportTypeStyle } from "../lib/reportTypes"
import { FindingsList } from "./reports/FindingsList"
import { ReportFacts, type Fact } from "./reports/ReportFacts"
import { CopyButton } from "./CopyButton"
import { ErrorState, LoadingState } from "./States"
import { TypeIcon } from "./TypeIcon"
import { Alert, AlertDescription } from "./ui/alert"
import { Dialog, DialogContent, DialogDescription, DialogTitle } from "./ui/dialog"

type JsonObject = Record<string, unknown>

const asObject = (value: unknown): JsonObject =>
  value !== null && typeof value === "object" && !Array.isArray(value) ? (value as JsonObject) : {}
const asText = (value: unknown) => (typeof value === "string" ? value : "")

function describeError(error: Error): string {
  if (error instanceof ApiError && error.status === 403) return "Access denied"
  if (error instanceof ApiError && error.status === 503) return "Service unavailable"
  return error.message
}

function readFacts(report: Report, showCluster: boolean): Fact[] {
  const data = asObject(report.data)
  const body = "report" in data ? asObject(data.report) : data
  const artifact = asObject(body.artifact)
  const scanner = asObject(body.scanner)
  const tag = asText(artifact.tag)
  const image = [asText(asObject(body.registry).server), asText(artifact.repository)]
    .filter(Boolean)
    .join("/")
  // `updated_at` only says when this server read the report.
  const scannedAt = asText(body.updateTimestamp) || asText(asObject(data.status).updateTimestamp)
  const time = scannedAt || report.updated_at
  return [
    { label: "Cluster", value: showCluster ? report.cluster : "" },
    { label: "Namespace", value: report.namespace },
    {
      label: scannedAt ? "Scanned" : "Updated",
      value: time ? new Date(time).toLocaleString() : "",
    },
    {
      label: "Scanner",
      value: [asText(scanner.name), asText(scanner.version)].filter(Boolean).join(" "),
    },
    { label: "Image", value: image && tag ? `${image}:${tag}` : image, copy: true },
    { label: "Digest", value: asText(artifact.digest), copy: true },
  ].filter(({ value }) => value)
}

interface ReportDetailsProps {
  typeName: string
  reportName: string
  cluster: string
  namespace: string
  isSingleClusterMode?: boolean
  /** Names the image instead of the container, for pages that list images. */
  byImage?: boolean
  /** The search to start with. */
  search?: string
  onClose: () => void
  shareUrl: string
}

export function ReportDetails({
  typeName,
  reportName,
  cluster,
  namespace,
  isSingleClusterMode = false,
  byImage = false,
  search,
  onClose,
  shareUrl,
}: ReportDetailsProps) {
  const {
    data: report,
    error,
    refetch,
  } = useQuery(queries.report({ cluster, namespace, type: typeName, name: reportName }))

  // The dialog opens from the URL, so it has no trigger of its own to return the focus to.
  const [opener] = useState(() => document.activeElement)

  // A failed refresh keeps the report on screen.
  const refreshError = report && error?.message
  useEffect(() => {
    if (refreshError)
      toast.error(`Could not refresh report details: ${refreshError}`, { id: "report" })
  }, [refreshError])

  const data = report?.data
  const summary = report && summarizeReport(report)
  const findings = useMemo(() => readFindings(asObject(data)), [data])

  return (
    <Dialog open onOpenChange={(open) => !open && onClose()}>
      <DialogContent
        onCloseAutoFocus={(event) => {
          event.preventDefault()
          if (opener instanceof HTMLElement) opener.focus({ preventScroll: true })
        }}
        onPointerDownOutside={(event) => {
          const target = event.detail.originalEvent.target
          if (target instanceof Element && target.closest("[data-sonner-toaster]")) {
            event.preventDefault()
          }
        }}
        className="flex h-dvh max-w-5xl flex-col gap-0 overflow-hidden p-0 sm:h-[90vh]"
      >
        <header className="flex shrink-0 items-center gap-3 border-b py-3 pl-4 pr-12 sm:pl-6">
          <TypeIcon type={typeName} />
          <div className="min-w-0">
            <DialogTitle className="truncate text-base leading-normal" title={reportName}>
              {(byImage && summary?.image) ||
                (summary ? scannedName(summary.name, summary.container) : reportName)}
            </DialogTitle>
            <DialogDescription className="truncate text-xs">
              {reportTypeStyle(typeName).title}
            </DialogDescription>
          </div>
          <CopyButton value={shareUrl} label="Copy link to this report" icon={Link} />
        </header>

        <div className="min-h-0 flex-1 overflow-y-auto p-4 sm:p-6">
          {!report &&
            (error ? (
              <ErrorState message={describeError(error)} onRetry={() => void refetch()} />
            ) : (
              <LoadingState />
            ))}
          {report && (
            <div className="space-y-4">
              {report.stale && (
                <Alert>
                  <AlertDescription>
                    The cluster is unavailable; this is the last copy of the report.
                  </AlertDescription>
                </Alert>
              )}
              <ReportFacts facts={readFacts(report, !isSingleClusterMode)} />
              {findings ? (
                <FindingsList {...findings} initialSearch={search} />
              ) : (
                <pre className="overflow-x-auto rounded-md border bg-muted p-4 text-xs">
                  {JSON.stringify(asObject(data).report ?? data, null, 2)}
                </pre>
              )}
            </div>
          )}
        </div>
      </DialogContent>
    </Dialog>
  )
}

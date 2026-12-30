import { useState, useEffect, useMemo, useCallback } from "react"
import { useQuery } from "@tanstack/react-query"
import { toast } from "sonner"
import { ApiError } from "../api/client"
import { queries } from "../lib/queries"
import { Button } from "./ui/button"
import { Dialog, DialogContent, DialogDescription, DialogTitle } from "./ui/dialog"
import { ErrorState, LoadingState } from "./ui/state"
import { TypeIcon } from "./ui/type-icon"
import { Check, Share2 } from "lucide-react"
import { ReportInfoCard } from "./reports/ReportInfoCard"
import { SummaryCard } from "./reports/SummaryCard"
import { VulnerabilitySection, type Vulnerability } from "./reports/VulnerabilitySection"
import { ChecksSection, type Check as ReportCheck } from "./reports/ChecksSection"
import { ReportContents } from "./reports/ReportContents"
import { reportTypeStyle } from "../lib/reportTypes"

type JsonObject = Record<string, unknown>

interface Summary {
  criticalCount?: number
  highCount?: number
  mediumCount?: number
  lowCount?: number
  noneCount?: number
}

interface ReportDetailsProps {
  typeName: string
  reportName: string
  cluster: string
  namespace: string
  isSingleClusterMode?: boolean
  onClose: () => void
  shareUrl?: string
}

function describeError(error: Error): string {
  if (error instanceof ApiError && error.status === 403) return "Access denied"
  if (error instanceof ApiError && error.status === 503) return "Service unavailable"
  return error.message
}

export function ReportDetails({
  typeName,
  reportName,
  cluster,
  namespace,
  isSingleClusterMode = false,
  onClose,
  shareUrl,
}: ReportDetailsProps) {
  const {
    data: report,
    error,
    refetch,
  } = useQuery(queries.report({ cluster, namespace, type: typeName, name: reportName }))
  const [copied, setCopied] = useState(false)

  // A failed refresh keeps the report on screen.
  const refreshError = report && error?.message
  useEffect(() => {
    if (refreshError)
      toast.error(`Could not refresh report details: ${refreshError}`, { id: "report" })
  }, [refreshError])

  const handleCopyLink = useCallback(() => {
    if (shareUrl) {
      navigator.clipboard
        .writeText(shareUrl)
        .then(() => {
          setCopied(true)
          setTimeout(() => setCopied(false), 2000)
        })
        .catch((err) => {
          console.error("Failed to copy link:", err)
        })
    }
  }, [shareUrl])

  // Memoized data extraction
  const reportData = useMemo<JsonObject | null>(() => {
    if (!report?.data || typeof report.data !== "object") return null
    const data = report.data as JsonObject
    if (data.report && typeof data.report === "object" && !Array.isArray(data.report)) {
      return data.report as JsonObject
    }
    return data
  }, [report?.data])

  // Compliance reports keep their results in status.
  const complianceStatus = useMemo<JsonObject>(() => {
    const status = (report?.data as JsonObject | undefined)?.status
    return status && typeof status === "object" ? (status as JsonObject) : {}
  }, [report?.data])

  const summary = useMemo(() => {
    if (!reportData || typeof reportData !== "object") return null
    return reportData.summary && typeof reportData.summary === "object"
      ? (reportData.summary as Summary)
      : null
  }, [reportData])

  const artifact = useMemo(() => {
    if (!reportData || typeof reportData !== "object") return null
    return reportData.artifact && typeof reportData.artifact === "object"
      ? (reportData.artifact as JsonObject)
      : null
  }, [reportData])

  const vulnerabilities = useMemo(() => {
    if (!reportData || typeof reportData !== "object") return []
    const vulns = reportData.vulnerabilities
    if (Array.isArray(vulns)) {
      return vulns as Vulnerability[]
    }
    return []
  }, [reportData])

  const hasVulnerabilitiesType = useMemo(() => {
    return vulnerabilities.length > 0
  }, [vulnerabilities])

  const registry = useMemo(() => {
    if (!reportData || typeof reportData !== "object") return null
    const registryObj = reportData.registry
    if (registryObj && typeof registryObj === "object") {
      const server = (registryObj as JsonObject).server
      return typeof server === "string" ? server : null
    }
    return null
  }, [reportData])

  const imageRef = useMemo(() => {
    if (!artifact) return null
    const parts: string[] = []
    if (registry) {
      parts.push(registry)
    }
    if (typeof artifact.repository === "string") {
      parts.push(artifact.repository)
    }
    if (parts.length > 0 && typeof artifact.tag === "string") {
      return `${parts.join("/")}:${artifact.tag}`
    }
    return parts.length > 0 ? parts.join("/") : null
  }, [artifact, registry])

  const checks = useMemo(() => {
    if (!reportData || typeof reportData !== "object") return []
    const checksData = reportData.checks
    if (Array.isArray(checksData)) {
      return checksData as ReportCheck[]
    }
    return []
  }, [reportData])

  const scanner = useMemo(() => {
    if (!reportData || typeof reportData !== "object") return null
    return reportData.scanner && typeof reportData.scanner === "object"
      ? (reportData.scanner as JsonObject)
      : null
  }, [reportData])

  return (
    <Dialog open onOpenChange={(open) => !open && onClose()}>
      <DialogContent
        onPointerDownOutside={(event) => {
          const target = event.detail.originalEvent.target
          if (target instanceof Element && target.closest("[data-sonner-toaster]")) {
            event.preventDefault()
          }
        }}
        className="max-h-[90vh] max-w-4xl gap-0 overflow-hidden bg-card p-0 sm:rounded-2xl"
      >
        <div className="flex items-center justify-between gap-2 border-b bg-gradient-to-r from-card to-muted/30 py-2.5 pl-4 pr-12">
          <div className="flex min-w-0 items-center gap-2">
            <TypeIcon type={typeName} />
            <div className="min-w-0">
              <DialogTitle className="text-base leading-tight">
                {reportTypeStyle(typeName).title}
              </DialogTitle>
              <DialogDescription className="truncate text-xs">{reportName}</DialogDescription>
            </div>
          </div>
          {shareUrl && (
            <Button
              onClick={handleCopyLink}
              variant="outline"
              size="sm"
              className="h-8 gap-1.5 px-2.5"
            >
              {copied ? (
                <>
                  <Check className="h-3.5 w-3.5 text-green-500" />
                  <span className="text-xs">Copied</span>
                </>
              ) : (
                <>
                  <Share2 className="h-3.5 w-3.5" />
                  <span className="text-xs">Share</span>
                </>
              )}
            </Button>
          )}
        </div>

        <div className="scrollbar-thin max-h-[calc(90vh-56px)] overflow-y-auto p-4">
          {!report &&
            (error ? (
              <ErrorState message={describeError(error)} onRetry={() => void refetch()} />
            ) : (
              <LoadingState label="Loading report details..." />
            ))}
          {report && (
            <div className="space-y-3">
              {report.stale && (
                <div className="rounded-lg border border-amber-500/30 bg-amber-500/10 px-3 py-2 text-sm text-amber-700 dark:text-amber-300">
                  This detail is from the local cache and may be stale because the cluster is
                  currently unavailable.
                </div>
              )}
              <ReportInfoCard
                report={report}
                imageRef={imageRef}
                artifact={artifact}
                scanner={scanner}
                isSingleClusterMode={isSingleClusterMode}
              />

              {summary && <SummaryCard summary={summary} />}

              {hasVulnerabilitiesType && <VulnerabilitySection vulnerabilities={vulnerabilities} />}

              {checks.length > 0 && <ChecksSection checks={checks} />}

              {reportData && <ReportContents report={reportData} status={complianceStatus} />}
            </div>
          )}
        </div>
      </DialogContent>
    </Dialog>
  )
}

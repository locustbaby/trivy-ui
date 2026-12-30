import { useState, useCallback } from "react"
import { Check, Copy } from "lucide-react"
import type { Report } from "../../api/client"

type JsonObject = Record<string, unknown>

interface CopyableFieldProps {
  value: string
  fieldId: string
  className?: string
  copiedField: string | null
  onCopy: (value: string, fieldId: string) => void
}

function CopyableField({
  value,
  fieldId,
  className = "",
  copiedField,
  onCopy,
}: CopyableFieldProps) {
  return (
    <button
      onClick={() => onCopy(value, fieldId)}
      className={`group inline-flex cursor-pointer items-center gap-1.5 text-left transition-colors hover:text-primary ${className}`}
      title="Click to copy"
    >
      <span className={copiedField === fieldId ? "text-green-500" : ""}>{value}</span>
      {copiedField === fieldId ? (
        <Check className="h-3.5 w-3.5 flex-shrink-0 text-green-500" />
      ) : (
        <Copy className="h-3.5 w-3.5 flex-shrink-0 opacity-0 group-hover:opacity-50" />
      )}
    </button>
  )
}

interface ReportInfoCardProps {
  report: Report
  imageRef: string | null
  artifact: JsonObject | null
  scanner: JsonObject | null
  hasVulnerabilitiesType: boolean
  isSingleClusterMode?: boolean
}

export function ReportInfoCard({
  report,
  imageRef,
  artifact,
  scanner,
  hasVulnerabilitiesType,
  isSingleClusterMode = false,
}: ReportInfoCardProps) {
  const [copiedField, setCopiedField] = useState<string | null>(null)

  const copyToClipboard = useCallback((text: string, fieldId: string) => {
    navigator.clipboard
      .writeText(text)
      .then(() => {
        setCopiedField(fieldId)
        setTimeout(() => setCopiedField(null), 1500)
      })
      .catch((err) => {
        console.error("Failed to copy:", err)
      })
  }, [])

  return (
    <div className="rounded-lg border bg-gradient-to-br from-card to-muted/20 p-3">
      <div className="flex flex-wrap gap-x-6 gap-y-2 text-sm">
        <div className="flex items-center gap-1.5">
          <span className="text-xs text-muted-foreground">Name:</span>
          <CopyableField
            value={report.name}
            fieldId="name"
            className="font-semibold"
            copiedField={copiedField}
            onCopy={copyToClipboard}
          />
        </div>
        {!isSingleClusterMode && (
          <div className="flex items-center gap-1.5">
            <span className="text-xs text-muted-foreground">Cluster:</span>
            <CopyableField
              value={report.cluster}
              fieldId="cluster"
              copiedField={copiedField}
              onCopy={copyToClipboard}
            />
          </div>
        )}
        {report.namespace && (
          <div className="flex items-center gap-1.5">
            <span className="text-xs text-muted-foreground">Namespace:</span>
            <CopyableField
              value={report.namespace}
              fieldId="namespace"
              copiedField={copiedField}
              onCopy={copyToClipboard}
            />
          </div>
        )}
        {report.updated_at && (
          <div className="flex items-center gap-1.5">
            <span className="text-xs text-muted-foreground">Updated:</span>
            <span>{new Date(report.updated_at).toLocaleString()}</span>
          </div>
        )}
        {hasVulnerabilitiesType && scanner && typeof scanner.name === "string" && (
          <div className="flex items-center gap-1.5">
            <span className="text-xs text-muted-foreground">Scanner:</span>
            <span className="font-medium">
              {String(scanner.name)}
              {scanner.version ? ` v${String(scanner.version)}` : ""}
            </span>
          </div>
        )}
      </div>

      {imageRef && (
        <div className="mt-2 border-t pt-2">
          <button
            onClick={() => copyToClipboard(imageRef, "image")}
            className="group flex w-full cursor-pointer items-center justify-between gap-2 break-all rounded bg-muted/50 px-2 py-1.5 text-left font-mono text-xs transition-colors hover:bg-muted"
            title="Click to copy"
          >
            <span className={copiedField === "image" ? "text-green-500" : ""}>{imageRef}</span>
            {copiedField === "image" ? (
              <Check className="h-3.5 w-3.5 flex-shrink-0 text-green-500" />
            ) : (
              <Copy className="h-3.5 w-3.5 flex-shrink-0 opacity-0 group-hover:opacity-50" />
            )}
          </button>
        </div>
      )}

      {hasVulnerabilitiesType && artifact && typeof artifact.digest === "string" && (
        <div className="mt-1.5">
          <button
            onClick={() => copyToClipboard(String(artifact.digest), "digest")}
            className="group flex w-full cursor-pointer items-center justify-between gap-2 break-all rounded bg-muted/50 px-2 py-1.5 text-left font-mono text-xs transition-colors hover:bg-muted"
            title="Click to copy"
          >
            <span className={copiedField === "digest" ? "text-green-500" : ""}>
              {String(artifact.digest)}
            </span>
            {copiedField === "digest" ? (
              <Check className="h-3.5 w-3.5 flex-shrink-0 text-green-500" />
            ) : (
              <Copy className="h-3.5 w-3.5 flex-shrink-0 opacity-0 group-hover:opacity-50" />
            )}
          </button>
        </div>
      )}
    </div>
  )
}

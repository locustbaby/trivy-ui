import type { Report, SeverityTotals } from "../api/client"

type JsonObject = Record<string, unknown>

function asObject(value: unknown): JsonObject {
  return value !== null && typeof value === "object" && !Array.isArray(value)
    ? (value as JsonObject)
    : {}
}

const asText = (value: unknown) => (typeof value === "string" ? value : "")

export interface ReportSummary {
  kind: string
  name: string
  container: string
  image: string
  scannedAt: string
  /** Absent for reports that list no findings, such as an SBOM. */
  counts?: SeverityTotals
  components: number
  /** Compliance only: the controls that were assessed and those that failed. */
  controls?: { total: number; failed: number }
}

/** What was scanned, in words shorter than the name of the report. */
export const scannedName = (resource: string, container?: string) =>
  container && container !== resource ? `${resource} / ${container}` : resource

/** Reads the fields of a list entry; the operator labels name the scanned resource. */
export function summarizeReport(report: Report): ReportSummary {
  const data = asObject(report.data)
  const labels = asObject(asObject(data.metadata).labels)
  const body = "report" in data ? asObject(data.report) : data
  const summary = asObject(body.summary)
  const artifact = asObject(body.artifact)
  const count = (key: string) => Number(summary[key]) || 0
  const repository = asText(artifact.repository)
  const tag = asText(artifact.tag)
  return {
    kind: asText(labels["trivy-operator.resource.kind"]),
    name: asText(labels["trivy-operator.resource.name"]) || asText(summary.title) || report.name,
    container: asText(labels["trivy-operator.container.name"]),
    image: repository && tag ? `${repository}:${tag}` : repository,
    scannedAt: asText(body.updateTimestamp) || report.updated_at || "",
    counts:
      "criticalCount" in summary
        ? {
            critical: count("criticalCount"),
            high: count("highCount"),
            medium: count("mediumCount"),
            low: count("lowCount"),
          }
        : undefined,
    components: count("componentsCount"),
    controls:
      "controlCount" in summary
        ? { total: count("controlCount"), failed: count("failCount") }
        : undefined,
  }
}

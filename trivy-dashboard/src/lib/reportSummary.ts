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

/** The end that a Deployment gives the names of its ReplicaSets, in the alphabet of Kubernetes. */
const TEMPLATE_HASH = /-[bcdfghjklmnpqrstvwxz2456789]{6,10}$/

/** A ReplicaSet of a Deployment changes its name with every release, so the Deployment is named instead. */
export function owner(kind: string, name: string): { kind: string; name: string } {
  return kind === "ReplicaSet" && TEMPLATE_HASH.test(name)
    ? { kind: "Deployment", name: name.replace(TEMPLATE_HASH, "") }
    : { kind, name }
}

/** What was scanned, in words shorter than the name of the report. */
export const scannedName = (resource: string, container?: string) =>
  container && container !== resource ? `${resource} / ${container}` : resource

/**
 * Reads the fields of a list entry. The operator names the scanned resource in a label, or in an
 * annotation when the name is no valid label, such as "system:node".
 */
export function summarizeReport(report: Report): ReportSummary {
  const data = asObject(report.data)
  const labels = asObject(asObject(data.metadata).labels)
  const annotations = asObject(asObject(data.metadata).annotations)
  const field = (key: string) => asText(labels[key]) || asText(annotations[key])
  const body = "report" in data ? asObject(data.report) : data
  const summary = asObject(body.summary)
  const artifact = asObject(body.artifact)
  const count = (key: string) => Number(summary[key]) || 0
  const repository = asText(artifact.repository)
  const tag = asText(artifact.tag)
  return {
    ...owner(
      field("trivy-operator.resource.kind"),
      field("trivy-operator.resource.name") || asText(summary.title) || report.name,
    ),
    container: field("trivy-operator.container.name"),
    image: repository && tag ? `${repository}:${tag}` : repository,
    scannedAt: asText(body.updateTimestamp) || report.updated_at || "",
    counts:
      "criticalCount" in summary
        ? {
            critical: count("criticalCount"),
            high: count("highCount"),
            medium: count("mediumCount"),
            low: count("lowCount"),
            unknown: count("unknownCount"),
          }
        : undefined,
    components: count("componentsCount"),
    controls:
      "controlCount" in summary
        ? { total: count("controlCount"), failed: count("failCount") }
        : undefined,
  }
}

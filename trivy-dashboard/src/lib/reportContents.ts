type JsonObject = Record<string, unknown>

const asObject = (value: unknown): JsonObject =>
  value !== null && typeof value === "object" && !Array.isArray(value) ? (value as JsonObject) : {}
const asList = (value: unknown): JsonObject[] => (Array.isArray(value) ? value.map(asObject) : [])
const asText = (value: unknown) => (typeof value === "string" ? value : "")

export interface ExposedSecret {
  title: string
  target: string
  match: string
  severity: string
}

export interface Component {
  name: string
  version: string
  type: string
  licenses: string[]
}

export interface Control {
  id: string
  name: string
  severity: string
  /** Absent for a control that has to be checked by hand. */
  failures?: number
  targets: string[]
}

const RANK = ["CRITICAL", "HIGH", "MEDIUM", "LOW"]
const rank = (severity: string) => {
  const index = RANK.indexOf(severity.toUpperCase())
  return index === -1 ? RANK.length : index
}

export function exposedSecrets(report: JsonObject): ExposedSecret[] {
  return asList(report.secrets)
    .map((secret) => ({
      title: asText(secret.title) || asText(secret.ruleID),
      target: asText(secret.target),
      match: asText(secret.match),
      severity: asText(secret.severity),
    }))
    .sort((a, b) => rank(a.severity) - rank(b.severity))
}

export function sbomComponents(report: JsonObject): Component[] {
  return asList(asObject(report.components).components)
    .map((component) => ({
      name: [asText(component.group), asText(component.name)].filter(Boolean).join("/"),
      version: asText(component.version),
      type: asText(component.type),
      licenses: asList(component.licenses)
        .map((entry) => {
          const license = asObject(entry.license)
          return asText(entry.expression) || asText(license.id) || asText(license.name)
        })
        .filter(Boolean),
    }))
    .sort((a, b) => a.name.localeCompare(b.name, undefined, { numeric: true }))
}

/** Reads both report formats of the operator, "summary" and "all"; failed controls come first. */
export function complianceControls(status: JsonObject): Control[] {
  const fromSummary = asList(asObject(status.summaryReport).controlCheck).map((control) => ({
    failures: typeof control.totalFail === "number" ? control.totalFail : undefined,
    targets: [] as string[],
    control,
  }))
  const fromDetail = asList(asObject(status.detailReport).results).map((control) => {
    const failed = asList(control.checks).filter((check) => check.success === false)
    const manual = failed.length === 0 && asText(control.status) !== ""
    return {
      failures: manual ? undefined : failed.length,
      targets: [...new Set(failed.map((check) => asText(check.target)).filter(Boolean))],
      control,
    }
  })
  return (fromSummary.length > 0 ? fromSummary : fromDetail)
    .map(({ failures, targets, control }) => ({
      id: asText(control.id),
      name: asText(control.name),
      severity: asText(control.severity),
      failures,
      targets,
    }))
    .sort(
      (a, b) =>
        Number(Boolean(b.failures)) - Number(Boolean(a.failures)) ||
        Number(a.failures === undefined) - Number(b.failures === undefined) ||
        rank(a.severity) - rank(b.severity) ||
        a.id.localeCompare(b.id, undefined, { numeric: true }),
    )
}

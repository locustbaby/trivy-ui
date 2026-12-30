import { SEVERITIES } from "./severity"

type JsonObject = Record<string, unknown>

const asObject = (value: unknown): JsonObject =>
  value !== null && typeof value === "object" && !Array.isArray(value) ? (value as JsonObject) : {}
const asList = (value: unknown): JsonObject[] => (Array.isArray(value) ? value.map(asObject) : [])
const asText = (value: unknown) =>
  typeof value === "string" ? value.trim() : typeof value === "number" ? String(value) : ""
const asTexts = (value: unknown): string[] =>
  (Array.isArray(value) ? value : [value]).map(asText).filter(Boolean)
const asDate = (value: unknown) => {
  const text = asText(value)
  return text && !Number.isNaN(Date.parse(text)) ? new Date(text).toLocaleDateString() : ""
}

export interface FindingDetail {
  label: string
  value: string | string[]
  kind?: "code" | "link"
}

/** One entry of a report, whatever the type of the report. */
export interface Finding {
  key: string
  title: string
  subtitle: string
  /** What the entries are filtered by: a severity, a result, or a kind of component. */
  group: string
  badge: string
  /** Vulnerabilities only: a version without it is released. */
  fixable?: boolean
  details: FindingDetail[]
}

export interface Findings {
  label: string
  items: Finding[]
  /** Said when there are no entries. */
  empty?: string
}

export const PASSED = "passed"
export const MANUAL = "manual"

const GROUP_ORDER: string[] = [...SEVERITIES, "unknown", "none"]
const LAST_GROUPS = [MANUAL, PASSED]

export function groupRank(group: string): number {
  const index = GROUP_ORDER.indexOf(group)
  if (index !== -1) return index
  return GROUP_ORDER.length + 1 + LAST_GROUPS.indexOf(group)
}

const severityOf = (item: JsonObject) => asText(item.severity).toLowerCase() || "unknown"
const present = (details: FindingDetail[]) => details.filter(({ value }) => value.length > 0)
const joined = (...parts: string[]) => parts.filter(Boolean).join(" · ")

function score(item: JsonObject): number {
  const nvd = asObject(asObject(item.cvss).nvd)
  return Number(item.score ?? nvd.V3Score ?? nvd.V2Score) || 0
}

function vulnerability(item: JsonObject): Finding {
  const id = asText(item.vulnerabilityID) || asText(item.id)
  const name = asText(item.resource) || asText(item.packageName)
  const installed = asText(item.installedVersion)
  const fixed = asText(item.fixedVersion)
  const versions = [installed, fixed].filter(Boolean).join(" → ")
  const severity = severityOf(item)
  return {
    key: [id, name, installed, asText(item.target)].join("|"),
    title: id,
    subtitle: joined(`${name} ${versions}`.trim(), asText(item.title)),
    group: severity,
    badge: severity,
    fixable: fixed !== "",
    details: present([
      { label: "Summary", value: asText(item.title) },
      { label: "Description", value: asText(item.description) },
      { label: "Package", value: `${name} ${installed}`.trim(), kind: "code" },
      {
        label: "Fixed in",
        value: fixed || "No fix released yet",
        kind: fixed ? "code" : undefined,
      },
      { label: "Found in", value: asText(item.target), kind: "code" },
      { label: "CVSS", value: score(item) ? score(item).toFixed(1) : "" },
      { label: "Published", value: asDate(item.publishedDate) },
      {
        label: "Link",
        value: asText(item.primaryLink) || asTexts(item.links)[0] || "",
        kind: "link",
      },
    ]),
  }
}

function check(item: JsonObject): Finding {
  const id = asText(item.checkID) || asText(item.id)
  const severity = severityOf(item)
  const passed = item.success === true
  const title = asText(item.title) || id
  const messages = asTexts(item.messages).filter((message) => message !== title)
  return {
    key: [id, ...asTexts(item.messages)].join("|"),
    title,
    subtitle: joined(id, messages[0] ?? ""),
    group: passed ? PASSED : severity,
    badge: passed ? PASSED : severity,
    details: present([
      { label: "Check", value: id, kind: "code" },
      { label: "Found", value: messages },
      { label: "Why", value: asText(item.description) },
      { label: "Fix", value: asText(item.remediation) },
    ]),
  }
}

function secret(item: JsonObject): Finding {
  const severity = severityOf(item)
  const rule = asText(item.ruleID)
  const target = asText(item.target)
  const match = asText(item.match)
  return {
    key: [rule, target, match].join("|"),
    title: asText(item.title) || rule,
    subtitle: target,
    group: severity,
    badge: severity,
    details: present([
      { label: "File", value: target, kind: "code" },
      { label: "Match", value: match, kind: "code" },
      { label: "Rule", value: rule },
      { label: "Category", value: asText(item.category) },
    ]),
  }
}

function component(item: JsonObject): Finding {
  const name = [asText(item.group), asText(item.name)].filter(Boolean).join("/")
  const version = asText(item.version)
  const type = asText(item.type)
  const licenses = asList(item.licenses)
    .map((entry) => {
      const license = asObject(entry.license)
      return asText(entry.expression) || asText(license.id) || asText(license.name)
    })
    .filter(Boolean)
  return {
    key: asText(item["bom-ref"]) || [type, name, version].join("|"),
    title: name,
    subtitle: joined(...licenses),
    group: type || "other",
    badge: version,
    details: present([
      { label: "Version", value: version, kind: "code" },
      { label: "Type", value: type.replace(/-/g, " ") },
      { label: "Licenses", value: licenses },
      { label: "Package URL", value: asText(item.purl), kind: "code" },
      {
        label: "Checksum",
        value: asList(item.hashes).map(({ alg, content }) => `${asText(alg)} ${asText(content)}`),
        kind: "code",
      },
    ]),
  }
}

/** Reads both report formats of the operator, "summary" and "all". */
function controls(data: JsonObject): Finding[] {
  const status = asObject(data.status)
  const summarized = asList(asObject(status.summaryReport).controlCheck)
  const detailed = asList(asObject(status.detailReport).results)
  const specs = new Map(
    asList(asObject(asObject(data.spec).compliance).controls).map((spec) => [
      asText(spec.id),
      spec,
    ]),
  )
  return (summarized.length > 0 ? summarized : detailed).map((control) => {
    const id = asText(control.id)
    const spec = specs.get(id) ?? {}
    const failed = asList(control.checks).filter((entry) => entry.success === false)
    const detailCount =
      failed.length === 0 && asText(control.status) !== "" ? undefined : failed.length
    // A control without a count has to be checked by hand.
    const failures =
      summarized.length > 0
        ? typeof control.totalFail === "number"
          ? control.totalFail
          : undefined
        : detailCount
    const severity = severityOf(control)
    const resources = [
      ...new Set(failed.map((entry) => asText(entry.target).replace(/^\//, "")).filter(Boolean)),
    ].sort()
    return {
      key: id,
      title: `${id} ${asText(control.name)}`,
      subtitle: "",
      group: failures === undefined ? MANUAL : failures === 0 ? PASSED : severity,
      badge:
        failures === undefined
          ? "manual check"
          : failures === 0
            ? PASSED
            : `${failures.toLocaleString()} failed`,
      details: present([
        { label: "Severity", value: severity.charAt(0).toUpperCase() + severity.slice(1) },
        { label: "Description", value: asText(control.description) || asText(spec.description) },
        {
          label: "Checks",
          value: asList(spec.checks).map((entry) => asText(entry.id)),
          kind: "code",
        },
        {
          label: "Fix",
          value: [...new Set(failed.flatMap((entry) => asTexts(entry.remediation)))],
        },
        {
          label: "Resources",
          value:
            failures && resources.length === 0
              ? "Not listed: the operator writes them only with compliance.reportType set to all"
              : resources,
          kind: resources.length > 0 ? "code" : undefined,
        },
      ]),
    }
  })
}

function uniqueKeys(items: Finding[]): Finding[] {
  const seen = new Map<string, number>()
  return items.map((item) => {
    const count = seen.get(item.key) ?? 0
    seen.set(item.key, count + 1)
    return count === 0 ? item : { ...item, key: `${item.key}#${count}` }
  })
}

const byGroup = (a: Finding, b: Finding) =>
  groupRank(a.group) - groupRank(b.group) ||
  a.title.localeCompare(b.title, undefined, { numeric: true })

/** Undefined for a report type whose content is not known. */
export function readFindings(data: JsonObject): Findings | undefined {
  const report = "report" in data ? asObject(data.report) : data
  const read = (label: string, items: Finding[]) => ({
    label,
    items: uniqueKeys(items).sort(byGroup),
  })
  if (Array.isArray(report.vulnerabilities)) {
    const byScore = asList(report.vulnerabilities).sort((a, b) => score(b) - score(a))
    return {
      label: "vulnerabilities",
      items: uniqueKeys(byScore.map(vulnerability)).sort(
        (a, b) => groupRank(a.group) - groupRank(b.group),
      ),
    }
  }
  if (Array.isArray(report.checks)) return read("checks", asList(report.checks).map(check))
  if (Array.isArray(report.secrets)) return read("secrets", asList(report.secrets).map(secret))
  if ("components" in report) {
    return read("components", asList(asObject(report.components).components).map(component))
  }
  if (data.kind === "ClusterComplianceReport") {
    return { ...read("controls", controls(data)), empty: "Not assessed yet" }
  }
  return undefined
}

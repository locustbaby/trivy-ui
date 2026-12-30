import type { SeverityTotals } from "../api/client"

export type FindingSeverity = keyof SeverityTotals

export const SEVERITIES: FindingSeverity[] = ["critical", "high", "medium", "low"]

const TEXT: Record<string, string> = {
  critical: "text-severity-critical",
  high: "text-severity-high",
  medium: "text-severity-medium",
  low: "text-severity-low",
}

const BADGE: Record<string, string> = {
  critical: "border-transparent bg-severity-critical/10 text-severity-critical",
  high: "border-transparent bg-severity-high/10 text-severity-high",
  medium: "border-transparent bg-severity-medium/10 text-severity-medium",
  low: "border-transparent bg-severity-low/10 text-severity-low",
  passed: "border-transparent bg-severity-none/10 text-severity-none",
}

export const severityText = (severity: string) => TEXT[severity] ?? "text-muted-foreground"

/** Classes for an outline badge. */
export const severityBadge = (severity: string) => BADGE[severity] ?? "text-muted-foreground"

export function parseSafeUrl(url: string): URL | null {
  try {
    const parsed = new URL(url)
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
      return null
    }
    return parsed
  } catch {
    return null
  }
}

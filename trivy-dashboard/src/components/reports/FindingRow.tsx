import { ChevronRight, ExternalLink } from "lucide-react"
import { MANUAL, PASSED, type Finding, type FindingDetail } from "../../lib/findings"
import { getSeverityBadgeColor, parseSafeUrl, SEVERITIES } from "../../lib/severity"
import { cn } from "../../lib/utils"

function badgeColor(group: string): string {
  if (group === PASSED) {
    return "bg-emerald-100 text-emerald-700 dark:bg-emerald-900/50 dark:text-emerald-300"
  }
  return group === MANUAL ? "text-muted-foreground" : getSeverityBadgeColor(group)
}

function DetailValue({ value, kind }: FindingDetail) {
  const values = Array.isArray(value) ? value : [value]
  if (kind === "link") {
    const url = parseSafeUrl(values[0])
    if (!url) return values[0]
    return (
      <a
        href={url.href}
        target="_blank"
        rel="noopener noreferrer"
        className="inline-flex items-center gap-1.5 text-primary hover:underline"
      >
        {url.hostname + url.pathname}
        <ExternalLink className="h-3.5 w-3.5 shrink-0" />
      </a>
    )
  }
  return values.map((line, index) => (
    <p key={index} className={cn("whitespace-pre-line", kind === "code" && "font-mono text-xs/5")}>
      {line}
    </p>
  ))
}

interface FindingRowProps {
  finding: Finding
  open: boolean
  onToggle: (key: string) => void
}

export function FindingRow({ finding, open, onToggle }: FindingRowProps) {
  const { key, title, subtitle, group, badge, details } = finding
  const isStatus = SEVERITIES.some((severity) => severity === group) || group === PASSED
  return (
    <li>
      <button
        type="button"
        aria-expanded={open}
        onClick={() => onToggle(key)}
        className={cn(
          "group flex w-full items-center gap-3 px-4 py-2.5 text-left outline-none transition-colors hover:bg-primary/5 focus-visible:bg-primary/5 focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-primary/50",
          open && "bg-muted/40",
        )}
      >
        <ChevronRight
          className={cn(
            "h-4 w-4 shrink-0 text-muted-foreground/50 transition-transform group-hover:text-primary",
            open && "rotate-90",
          )}
        />
        <span className="min-w-0 flex-1">
          <span
            className={cn(
              "text-sm font-semibold transition-colors group-hover:text-primary",
              open ? "block break-words" : "line-clamp-2 break-words sm:line-clamp-1",
            )}
          >
            {title}
          </span>
          {subtitle && !open && (
            <span className="block truncate text-xs text-muted-foreground">{subtitle}</span>
          )}
        </span>
        {badge && (
          <span
            title={badge}
            className={cn(
              "max-w-[40%] shrink-0 truncate rounded-full px-2 py-0.5 text-xs",
              isStatus || group === "unknown"
                ? cn("font-semibold", badgeColor(group))
                : "font-mono text-muted-foreground",
              group === MANUAL && "font-sans",
              badge === group && "capitalize",
            )}
          >
            {badge}
          </span>
        )}
      </button>
      {open && (
        <dl className="grid gap-x-4 gap-y-1 bg-muted/40 px-4 pb-4 pt-1 text-sm sm:grid-cols-[7rem_minmax(0,1fr)] sm:gap-y-2.5 sm:pl-11">
          {details.map((detail) => (
            <div key={detail.label} className="contents">
              <dt className="pt-1.5 text-xs leading-5 text-muted-foreground sm:pt-0">
                {detail.label}
              </dt>
              <dd className="scrollbar-thin max-h-60 min-w-0 overflow-y-auto [overflow-wrap:anywhere]">
                <DetailValue {...detail} />
              </dd>
            </div>
          ))}
        </dl>
      )}
    </li>
  )
}

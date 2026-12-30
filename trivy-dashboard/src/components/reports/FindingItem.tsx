import { ExternalLink } from "lucide-react"
import type { Finding, FindingDetail } from "../../lib/findings"
import { parseSafeUrl, severityBadge } from "../../lib/severity"
import { cn } from "../../lib/utils"
import { AccordionContent, AccordionItem, AccordionTrigger } from "../ui/accordion"
import { Badge } from "../ui/badge"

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

export function FindingItem({ finding }: { finding: Finding }) {
  const { key, title, subtitle, group, badge, details } = finding
  return (
    <AccordionItem value={key}>
      <AccordionTrigger className="min-w-0 gap-3 py-3 hover:no-underline">
        <span className="min-w-0 flex-1">
          <span className="block break-words">{title}</span>
          {subtitle && (
            <span className="block truncate text-xs font-normal text-muted-foreground">
              {subtitle}
            </span>
          )}
        </span>
        {badge && (
          <Badge
            variant="outline"
            title={badge}
            className={cn("max-w-[40%] shrink-0", severityBadge(group))}
          >
            <span className={cn("truncate", badge === group && "capitalize")}>{badge}</span>
          </Badge>
        )}
      </AccordionTrigger>
      <AccordionContent>
        <dl className="grid gap-x-4 gap-y-1 sm:grid-cols-[7rem_minmax(0,1fr)] sm:gap-y-2">
          {details.map((detail) => (
            <div key={detail.label} className="contents">
              <dt className="text-muted-foreground">{detail.label}</dt>
              <dd className="max-h-60 min-w-0 overflow-y-auto [overflow-wrap:anywhere]">
                <DetailValue {...detail} />
              </dd>
            </div>
          ))}
        </dl>
      </AccordionContent>
    </AccordionItem>
  )
}

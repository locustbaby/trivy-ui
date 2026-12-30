import { CopyButton } from "../CopyButton"

export interface Fact {
  label: string
  value: string
  /** Long values that are pasted elsewhere, such as an image. */
  copy?: boolean
}

export function ReportFacts({ facts }: { facts: Fact[] }) {
  const short = facts.filter(({ copy }) => !copy)
  const long = facts.filter(({ copy }) => copy)
  return (
    <div className="space-y-1 text-sm">
      <dl className="flex flex-wrap gap-x-6 gap-y-1">
        {short.map(({ label, value }) => (
          <div key={label} className="flex min-w-0 gap-1.5">
            <dt className="shrink-0 text-muted-foreground">{label}</dt>
            <dd className="min-w-0 font-medium [overflow-wrap:anywhere]">{value}</dd>
          </div>
        ))}
      </dl>
      <dl>
        {long.map(({ label, value }) => (
          <div key={label} className="flex items-center gap-1.5">
            <dt className="w-12 shrink-0 text-muted-foreground">{label}</dt>
            <dd className="flex min-w-0 items-center gap-1 font-mono text-xs">
              <span className="min-w-0 truncate" title={value}>
                {value}
              </span>
              <CopyButton value={value} label={`Copy ${label.toLowerCase()}`} />
            </dd>
          </div>
        ))}
      </dl>
    </div>
  )
}

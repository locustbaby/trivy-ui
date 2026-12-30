import { Boxes, CheckCircle2, KeyRound, ShieldCheck } from "lucide-react"
import { complianceControls, exposedSecrets, sbomComponents } from "../../lib/reportContents"
import type { Control } from "../../lib/reportContents"
import { getSeverityBadgeColor } from "../../lib/severity"
import { cn } from "../../lib/utils"
import { ListSection } from "./ListSection"

function SeverityLabel({ severity, children }: { severity: string; children?: string }) {
  return (
    <span
      className={cn("rounded-full px-2 py-0.5 font-semibold", getSeverityBadgeColor(severity))}
      title={severity}
    >
      {children ?? severity}
    </span>
  )
}

function ControlResult({ control }: { control: Control }) {
  if (control.failures === undefined) {
    return <span className="text-muted-foreground">Manual check</span>
  }
  if (control.failures === 0) {
    return (
      <span className="flex items-center gap-1 font-medium text-emerald-600 dark:text-emerald-400">
        <CheckCircle2 className="h-3.5 w-3.5" />
        Passed
      </span>
    )
  }
  return (
    <SeverityLabel severity={control.severity}>
      {`${control.failures.toLocaleString()} failed`}
    </SeverityLabel>
  )
}

interface ReportContentsProps {
  report: Record<string, unknown>
  status: Record<string, unknown>
}

/** The findings of reports that hold neither vulnerabilities nor checks. */
export function ReportContents({ report, status }: ReportContentsProps) {
  const secrets = exposedSecrets(report)
  const components = sbomComponents(report)
  const controls = complianceControls(status)
  return (
    <>
      {secrets.length > 0 && (
        <ListSection
          title="Exposed secrets"
          icon={KeyRound}
          items={secrets.map(({ title, target, match, severity }) => ({
            title,
            detail: [target, match].filter(Boolean).join(" · "),
            badge: <SeverityLabel severity={severity} />,
          }))}
        />
      )}
      {components.length > 0 && (
        <ListSection
          title="Components"
          icon={Boxes}
          items={components.map(({ name, version, type, licenses }) => ({
            title: name,
            detail: [type, ...licenses].filter(Boolean).join(" · "),
            badge: <span className="font-mono text-muted-foreground">{version}</span>,
          }))}
        />
      )}
      {controls.length > 0 && (
        <ListSection
          title="Controls"
          icon={ShieldCheck}
          items={controls.map((control) => ({
            title: `${control.id} ${control.name}`,
            detail: control.targets.join(", "),
            badge: <ControlResult control={control} />,
          }))}
        />
      )}
    </>
  )
}

import {
  Boxes,
  Bug,
  ClipboardCheck,
  Cpu,
  FileText,
  KeyRound,
  ShieldCheck,
  Users,
  type LucideIcon,
} from "lucide-react"
import type { ReportType } from "../api/client"

interface TypeStyle {
  match: string
  title: string
  icon: LucideIcon
}

// The order is the order in which types are shown.
const STYLES: TypeStyle[] = [
  {
    match: "vulnerab",
    title: "Vulnerabilities",
    icon: Bug,
  },
  {
    match: "config",
    title: "Config Audit",
    icon: ClipboardCheck,
  },
  {
    match: "secret",
    title: "Exposed Secrets",
    icon: KeyRound,
  },
  {
    match: "rbac",
    title: "RBAC Assessment",
    icon: Users,
  },
  {
    match: "infra",
    title: "Infra Assessment",
    icon: Cpu,
  },
  {
    match: "complian",
    title: "Compliance",
    icon: ShieldCheck,
  },
  {
    match: "sbom",
    title: "SBOM",
    icon: Boxes,
  },
]

export function reportTypeStyle(name: string): TypeStyle {
  const lower = name.toLowerCase()
  return (
    STYLES.find((style) => lower.includes(style.match)) ?? {
      match: "",
      title: name.replace(/^cluster/i, "").replace(/reports?$/i, ""),
      icon: FileText,
    }
  )
}

export function sortReportTypes(types: ReportType[]): ReportType[] {
  const rank = (type: ReportType) => {
    const index = STYLES.findIndex((style) => type.name.includes(style.match))
    return index === -1 ? STYLES.length : index
  }
  return [...types].sort(
    (a, b) =>
      Number(b.namespaced) - Number(a.namespaced) ||
      rank(a) - rank(b) ||
      a.name.localeCompare(b.name),
  )
}

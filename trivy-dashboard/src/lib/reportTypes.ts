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
  color: string
  background: string
}

// The order is the order in which types are shown.
const STYLES: TypeStyle[] = [
  {
    match: "vulnerab",
    title: "Vulnerabilities",
    icon: Bug,
    color: "text-red-500 dark:text-red-400",
    background: "bg-red-500/10",
  },
  {
    match: "config",
    title: "Config Audit",
    icon: ClipboardCheck,
    color: "text-blue-500 dark:text-blue-400",
    background: "bg-blue-500/10",
  },
  {
    match: "secret",
    title: "Exposed Secrets",
    icon: KeyRound,
    color: "text-amber-500 dark:text-amber-400",
    background: "bg-amber-500/10",
  },
  {
    match: "rbac",
    title: "RBAC Assessment",
    icon: Users,
    color: "text-purple-500 dark:text-purple-400",
    background: "bg-purple-500/10",
  },
  {
    match: "infra",
    title: "Infra Assessment",
    icon: Cpu,
    color: "text-indigo-500 dark:text-indigo-400",
    background: "bg-indigo-500/10",
  },
  {
    match: "complian",
    title: "Compliance",
    icon: ShieldCheck,
    color: "text-teal-500 dark:text-teal-400",
    background: "bg-teal-500/10",
  },
  {
    match: "sbom",
    title: "SBOM",
    icon: Boxes,
    color: "text-emerald-500 dark:text-emerald-400",
    background: "bg-emerald-500/10",
  },
]

export function reportTypeStyle(name: string): TypeStyle {
  const lower = name.toLowerCase()
  return (
    STYLES.find((style) => lower.includes(style.match)) ?? {
      match: "",
      title: name.replace(/^cluster/i, "").replace(/reports?$/i, ""),
      icon: FileText,
      color: "text-muted-foreground",
      background: "bg-muted",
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

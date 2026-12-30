import * as React from "react"
import { useEffect, useMemo, useRef, useState } from "react"
import { api } from "../api/client"
import type { ClusterOverview, TrendRecord, WorkloadSummary } from "../api/client"
import {
  Shield,
  AlertTriangle,
  AlertCircle,
  Info,
  ShieldCheck,
  Loader2,
  X,
  Bug,
  ClipboardCheck,
  KeyRound,
  Cpu,
  Users,
  Boxes,
  Layers,
  ChevronRight,
} from "lucide-react"
import { Button } from "./ui/button"
import {
  AreaChart,
  Area,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip,
  ResponsiveContainer,
} from "recharts"
import { cn, formatReportTypeName } from "../lib/utils"

interface OverviewDashboardProps {
  selectedCluster?: string
  onSelectNamespace: (ns: string) => void
  onSelectWorkload: (w: WorkloadSummary) => void
  onSelectCluster: (cluster: string) => void
}

function getBreakdownIcon(type: string) {
  const lower = type.toLowerCase()
  if (lower.includes("vulnerab")) return Bug
  if (lower.includes("config")) return ClipboardCheck
  if (lower.includes("secret")) return KeyRound
  if (lower.includes("infra")) return Cpu
  if (lower.includes("rbac")) return Users
  if (lower.includes("sbom")) return Boxes
  if (lower.includes("complian")) return ShieldCheck
  return Layers
}

function OverviewDashboardInternal({
  selectedCluster,
  onSelectNamespace,
  onSelectWorkload,
  onSelectCluster,
}: OverviewDashboardProps) {
  const [data, setData] = useState<ClusterOverview | null>(null)
  const [trends, setTrends] = useState<TrendRecord[]>([])
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string>()
  const [retryCount, setRetryCount] = useState(0)
  const generationRef = useRef(0)

  useEffect(() => {
    const generation = ++generationRef.current
    const controller = new AbortController()
    setData(null)
    setTrends([])
    setError(undefined)
    const load = async () => {
      setLoading(true)
      try {
        const [ovData, trData] = await Promise.all([
          api.getOverview(selectedCluster, controller.signal),
          api.getOverviewTrends(selectedCluster, 30, controller.signal),
        ])
        if (generation === generationRef.current) {
          setData(ovData)
          setTrends(trData)
        }
      } catch (e) {
        if (e instanceof Error && e.name === "AbortError") return
        if (generation === generationRef.current) {
          setError(e instanceof Error ? e.message : "Failed to load overview")
        }
      } finally {
        if (generation === generationRef.current) setLoading(false)
      }
    }
    load()
    return () => controller.abort()
  }, [selectedCluster, retryCount])

  const chartData = useMemo(
    () =>
      trends.map((t) => {
        const d = new Date(t.timestamp)
        return {
          name: `${d.getMonth() + 1}/${d.getDate()} ${String(d.getHours()).padStart(2, "0")}:00`,
          critical: t.critical,
          high: t.high,
          medium: t.medium,
        }
      }),
    [trends],
  )

  if (loading) {
    return (
      <div className="flex h-[60vh] items-center justify-center">
        <Loader2 className="h-8 w-8 animate-spin text-muted-foreground" />
      </div>
    )
  }

  if (error && !loading) {
    return (
      <div className="flex flex-col items-center justify-center rounded-2xl border bg-card/50 py-16">
        <X className="mb-3 h-12 w-12 text-destructive" />
        <div className="mb-4 font-medium text-destructive">{error}</div>
        <Button onClick={() => setRetryCount((count) => count + 1)} size="sm">
          Retry
        </Button>
      </div>
    )
  }

  if (!data) return null

  return (
    <div className="animate-in fade-in slide-in-from-bottom-4 space-y-6 duration-500 ease-out">
      {/* Severities Row */}
      <div className="grid grid-cols-2 gap-4 lg:grid-cols-4">
        {[
          {
            label: "Critical",
            count: data.severity_totals.critical,
            icon: Shield,
            color: "text-red-500",
            bg: "bg-red-500/10 border-red-500/20",
          },
          {
            label: "High",
            count: data.severity_totals.high,
            icon: AlertTriangle,
            color: "text-orange-500",
            bg: "bg-orange-500/10 border-orange-500/20",
          },
          {
            label: "Medium",
            count: data.severity_totals.medium,
            icon: AlertCircle,
            color: "text-yellow-500",
            bg: "bg-yellow-500/10 border-yellow-500/20",
          },
          {
            label: "Low",
            count: data.severity_totals.low,
            icon: Info,
            color: "text-blue-500",
            bg: "bg-blue-500/10 border-blue-500/20",
          },
        ].map((sev, idx) => (
          <div
            key={idx}
            className={`rounded-2xl border p-4 ${sev.bg} shadow-xs flex items-center justify-between`}
          >
            <div>
              <p className="text-xs font-semibold uppercase tracking-wider text-muted-foreground">
                {sev.label}
              </p>
              <h3 className={`mt-1 text-3xl font-bold tracking-tight ${sev.color}`}>
                {sev.count.toLocaleString()}
              </h3>
            </div>
            <div className={`shadow-xs rounded-xl border bg-background/50 p-2.5`}>
              <sev.icon className={`h-6 w-6 ${sev.color}`} />
            </div>
          </div>
        ))}
      </div>

      <div className="grid grid-cols-1 items-stretch gap-6 lg:grid-cols-3">
        {/* Trend Chart */}
        <div className="flex flex-col justify-between rounded-2xl border bg-card p-5 shadow-sm lg:col-span-2">
          <div className="mb-4 flex items-center justify-between">
            <div>
              <h3 className="text-base font-semibold">30-Day Trend</h3>
              <p className="text-xs text-muted-foreground">
                Historical vulnerability and misconfiguration volume
              </p>
            </div>
          </div>
          <div className="h-[320px] min-h-[260px] w-full flex-1">
            <ResponsiveContainer width="100%" height="100%">
              <AreaChart data={chartData} margin={{ top: 10, right: 10, left: -20, bottom: 0 }}>
                <defs>
                  <linearGradient id="colorCritical" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%" stopColor="#ef4444" stopOpacity={0.3} />
                    <stop offset="95%" stopColor="#ef4444" stopOpacity={0} />
                  </linearGradient>
                  <linearGradient id="colorHigh" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%" stopColor="#f97316" stopOpacity={0.3} />
                    <stop offset="95%" stopColor="#f97316" stopOpacity={0} />
                  </linearGradient>
                </defs>
                <CartesianGrid
                  strokeDasharray="3 3"
                  vertical={false}
                  stroke="currentColor"
                  className="text-muted-foreground/20"
                />
                <XAxis
                  dataKey="name"
                  axisLine={false}
                  tickLine={false}
                  tick={{ fontSize: 12 }}
                  stroke="currentColor"
                  className="text-muted-foreground"
                />
                <YAxis
                  axisLine={false}
                  tickLine={false}
                  tick={{ fontSize: 12 }}
                  stroke="currentColor"
                  className="text-muted-foreground"
                />
                <Tooltip
                  contentStyle={{
                    backgroundColor: "hsl(var(--card))",
                    borderColor: "hsl(var(--border))",
                    borderRadius: "8px",
                  }}
                />
                <Area
                  type="monotone"
                  dataKey="critical"
                  stroke="#ef4444"
                  fillOpacity={1}
                  fill="url(#colorCritical)"
                  strokeWidth={2}
                />
                <Area
                  type="monotone"
                  dataKey="high"
                  stroke="#f97316"
                  fillOpacity={1}
                  fill="url(#colorHigh)"
                  strokeWidth={2}
                />
              </AreaChart>
            </ResponsiveContainer>
          </div>
        </div>

        {/* Scan Category Matrix */}
        <div className="flex flex-col justify-between rounded-2xl border bg-card p-5 shadow-sm">
          <div className="mb-3 flex items-center justify-between">
            <h3 className="text-base font-semibold">Scan Breakdown</h3>
            <span className="text-xs font-medium text-muted-foreground">
              {Object.keys(data.scan_types_breakdown).length} types
            </span>
          </div>
          <div className="scrollbar-thin max-h-[320px] flex-1 space-y-3 overflow-y-auto pr-1.5">
            {Object.entries(data.scan_types_breakdown).map(([type, stats]) => {
              const passRate =
                stats.scanned > 0
                  ? Math.round(((stats.scanned - stats.failed) / stats.scanned) * 100)
                  : 100
              const isHealthy = passRate > 80
              const Icon = getBreakdownIcon(type)
              const formattedName = formatReportTypeName(type)
              return (
                <div
                  key={type}
                  className="rounded-xl border bg-background/50 p-2.5 transition-colors hover:bg-muted/40"
                >
                  <div className="mb-1.5 flex items-center justify-between text-xs">
                    <div className="flex min-w-0 items-center gap-2">
                      <Icon className="h-3.5 w-3.5 flex-shrink-0 text-muted-foreground" />
                      <span className="truncate font-semibold" title={formattedName}>
                        {formattedName}
                      </span>
                    </div>
                    <span
                      className={cn(
                        "py-0.2 whitespace-nowrap rounded px-1.5 text-[11px] font-semibold",
                        isHealthy
                          ? "bg-green-500/10 text-green-600 dark:text-green-400"
                          : "bg-amber-500/10 text-amber-600 dark:text-amber-400",
                      )}
                    >
                      {passRate}% Pass
                    </span>
                  </div>
                  <div className="h-1.5 w-full overflow-hidden rounded-full bg-muted">
                    <div
                      className={`h-full rounded-full transition-all ${isHealthy ? "bg-green-500" : "bg-orange-500"}`}
                      style={{ width: `${passRate}%` }}
                    />
                  </div>
                  <div className="mt-1 flex justify-between text-[10px] text-muted-foreground">
                    <span>{stats.scanned.toLocaleString()} Scanned</span>
                    <span>
                      {stats.failed > 0 ? `${stats.failed.toLocaleString()} Issues` : "No issues"}
                    </span>
                  </div>
                </div>
              )
            })}
          </div>
        </div>
      </div>

      <div className="grid grid-cols-1 items-stretch gap-6 lg:grid-cols-2">
        {/* Top Vulnerable Workloads */}
        <div className="flex flex-col justify-between rounded-2xl border bg-card p-5 shadow-sm">
          <div className="mb-4 flex items-center justify-between">
            <h3 className="text-base font-semibold">Top Vulnerable Workloads</h3>
            <span className="text-xs text-muted-foreground">
              {data.top_vulnerable_workloads.length} items
            </span>
          </div>
          <div className="scrollbar-thin max-h-[300px] flex-1 space-y-2 overflow-y-auto pr-1">
            {data.top_vulnerable_workloads.map((w) => (
              <button
                key={JSON.stringify([w.cluster, w.namespace, w.type, w.name])}
                onClick={() => onSelectWorkload(w)}
                className="group flex w-full items-center justify-between rounded-xl border bg-background/40 p-3 text-left transition-colors hover:bg-muted/50"
              >
                <div className="mr-3 overflow-hidden">
                  <p className="truncate text-sm font-semibold">{w.name}</p>
                  <p className="truncate text-xs text-muted-foreground">
                    {w.namespace} • {w.type}
                  </p>
                </div>
                <div className="flex flex-shrink-0 items-center gap-1.5">
                  {w.critical > 0 && (
                    <span className="rounded bg-red-500/10 px-2 py-0.5 text-xs font-medium text-red-500">
                      {w.critical} Crit
                    </span>
                  )}
                  {w.high > 0 && (
                    <span className="rounded bg-orange-500/10 px-2 py-0.5 text-xs font-medium text-orange-500">
                      {w.high} High
                    </span>
                  )}
                  <ChevronRight className="ml-1 h-4 w-4 text-muted-foreground/30 transition-all group-hover:translate-x-0.5 group-hover:text-primary" />
                </div>
              </button>
            ))}
            {data.top_vulnerable_workloads.length === 0 && (
              <div className="flex flex-col items-center justify-center py-8 text-center text-muted-foreground">
                <ShieldCheck className="mb-2 h-8 w-8 text-green-500" />
                No vulnerable workloads found
              </div>
            )}
          </div>
        </div>

        {/* Leaderboard */}
        <div className="flex flex-col justify-between rounded-2xl border bg-card p-5 shadow-sm">
          <div className="mb-4 flex items-center justify-between">
            <h3 className="text-base font-semibold">
              {selectedCluster ? "Namespace Risk Density" : "Cluster Health Leaderboard"}
            </h3>
            <span className="text-xs text-muted-foreground">
              {selectedCluster
                ? `${data.vulnerable_namespaces?.length || 0} namespaces`
                : `${data.vulnerable_clusters?.length || 0} clusters`}
            </span>
          </div>
          <div className="scrollbar-thin max-h-[300px] flex-1 space-y-2 overflow-y-auto pr-1">
            {!selectedCluster
              ? data.vulnerable_clusters?.map((c) => (
                  <button
                    key={c.name}
                    onClick={() => onSelectCluster(c.name)}
                    className="group flex w-full items-center justify-between rounded-xl border bg-background/40 p-3 text-left transition-colors hover:bg-muted/50"
                  >
                    <span className="mr-3 truncate text-sm font-semibold">{c.name}</span>
                    <div className="flex flex-shrink-0 items-center gap-1.5">
                      <span className="rounded bg-red-500/10 px-2 py-0.5 text-xs font-medium text-red-500">
                        {c.critical} Crit
                      </span>
                      <span className="rounded bg-orange-500/10 px-2 py-0.5 text-xs font-medium text-orange-500">
                        {c.high} High
                      </span>
                      <ChevronRight className="ml-1 h-4 w-4 text-muted-foreground/30 transition-all group-hover:translate-x-0.5 group-hover:text-primary" />
                    </div>
                  </button>
                ))
              : data.vulnerable_namespaces?.map((ns) => (
                  <button
                    key={`${ns.cluster || selectedCluster}\x00${ns.name}`}
                    onClick={() => onSelectNamespace(ns.name)}
                    className="group flex w-full items-center justify-between rounded-xl border bg-background/40 p-3 text-left transition-colors hover:bg-muted/50"
                  >
                    <span className="mr-3 truncate text-sm font-semibold">{ns.name}</span>
                    <div className="flex flex-shrink-0 items-center gap-1.5">
                      <span className="rounded bg-red-500/10 px-2 py-0.5 text-xs font-medium text-red-500">
                        {ns.critical} Crit
                      </span>
                      <span className="rounded bg-orange-500/10 px-2 py-0.5 text-xs font-medium text-orange-500">
                        {ns.high} High
                      </span>
                      <ChevronRight className="ml-1 h-4 w-4 text-muted-foreground/30 transition-all group-hover:translate-x-0.5 group-hover:text-primary" />
                    </div>
                  </button>
                ))}
            {(!selectedCluster &&
              (!data.vulnerable_clusters || data.vulnerable_clusters.length === 0)) ||
            (selectedCluster &&
              (!data.vulnerable_namespaces || data.vulnerable_namespaces.length === 0)) ? (
              <div className="flex flex-col items-center justify-center py-8 text-center text-muted-foreground">
                <ShieldCheck className="mb-2 h-8 w-8 text-green-500" />
                Excellent health state
              </div>
            ) : null}
          </div>
        </div>
      </div>
    </div>
  )
}

export const OverviewDashboard = React.memo(OverviewDashboardInternal)

import * as React from "react"
import { useEffect, useMemo, useRef, useState, type ReactNode } from "react"
import { api } from "../api/client"
import type { ClusterOverview, TrendRecord, Cluster } from "../api/client"
import { Activity, ArrowUpRight, Server, Shield, ShieldCheck } from "lucide-react"
import { TrendChart } from "./TrendChart"
import { Panel, PanelRow } from "./ui/panel"
import { SeverityBadges, SeverityCards } from "./ui/severity"
import { ErrorState, LoadingState } from "./ui/state"
import { Area, AreaChart, ResponsiveContainer } from "recharts"

interface GlobalHubProps {
  clusters: Cluster[]
  onSelectCluster: (cluster: string) => void
  userMenu?: ReactNode
}

function GlobalHubInternal({ clusters, onSelectCluster, userMenu }: GlobalHubProps) {
  const [globalData, setGlobalData] = useState<ClusterOverview | null>(null)
  const [globalTrends, setGlobalTrends] = useState<TrendRecord[]>([])
  const [clusterTrends, setClusterTrends] = useState<Record<string, TrendRecord[]>>({})
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string>()
  const [retryCount, setRetryCount] = useState(0)
  const generationRef = useRef(0)
  const clustersRef = useRef(clusters)
  clustersRef.current = clusters
  const clusterKey = clusters.map((cluster) => cluster.name).join("\x00")

  useEffect(() => {
    const generation = ++generationRef.current
    const controller = new AbortController()
    const load = async () => {
      setLoading(true)
      setError(undefined)
      try {
        const [ovData, trData] = await Promise.all([
          api.getOverview(undefined, undefined, controller.signal),
          api.getOverviewTrends(undefined, 30, controller.signal),
        ])
        if (generation !== generationRef.current) return
        setGlobalData(ovData)
        setGlobalTrends(trData.filter((point) => point.cluster === "" && !point.namespace))

        if (generation === generationRef.current) {
          const trendsMap: Record<string, TrendRecord[]> = {}
          for (const clusterName of clustersRef.current.map((cluster) => cluster.name)) {
            trendsMap[clusterName] = trData.filter(
              (point) => point.cluster === clusterName && !point.namespace,
            )
          }
          if (generation === generationRef.current) setClusterTrends(trendsMap)
        }
      } catch (e) {
        if (!(e instanceof Error && e.name === "AbortError")) {
          if (generation === generationRef.current) {
            setError(e instanceof Error ? e.message : "Failed to load fleet overview")
          }
        }
      } finally {
        if (generation === generationRef.current) setLoading(false)
      }
    }
    load()
    return () => controller.abort()
  }, [clusterKey, retryCount])

  const clusterHealth = useMemo(() => {
    return new Map(
      (globalData?.vulnerable_clusters || []).map((cluster) => [cluster.name, cluster]),
    )
  }, [globalData?.vulnerable_clusters])

  const miniTrends = useMemo(() => {
    return Object.fromEntries(
      Object.entries(clusterTrends).map(([name, trend]) => [
        name,
        trend.map((point) => ({ value: point.critical + point.high })),
      ]),
    ) as Record<string, { value: number }[]>
  }, [clusterTrends])

  const getMiniSparkline = (cname: string) => {
    return miniTrends[cname] || []
  }

  if (loading) return <LoadingState label="Loading Fleet Overview..." />
  if (!globalData && error) {
    return <ErrorState message={error} onRetry={() => setRetryCount((count) => count + 1)} />
  }
  if (!globalData) return null

  return (
    <div className="scrollbar-thin min-h-screen overflow-y-auto bg-gradient-to-br from-background via-background to-muted/20">
      <div className="animate-in fade-in slide-in-from-bottom-4 mx-auto max-w-7xl space-y-6 p-6 duration-500 ease-out sm:p-8">
        {/* Header Section */}
        <header className="flex flex-col justify-between gap-4 border-b pb-6 sm:flex-row sm:items-center">
          <div className="flex items-center gap-3.5">
            <div className="flex-shrink-0 rounded-2xl bg-gradient-to-br from-primary to-purple-600 p-3 text-white shadow-md shadow-primary/20">
              <Shield className="h-7 w-7" />
            </div>
            <div>
              <div className="flex flex-wrap items-center gap-2.5">
                <h1 className="text-2xl font-bold tracking-tight sm:text-3xl">
                  Fleet Security Hub
                </h1>
                <span className="rounded-full border border-primary/20 bg-primary/10 px-2.5 py-0.5 text-xs font-semibold text-primary">
                  {clusters.length} Clusters Connected
                </span>
              </div>
              <p className="mt-0.5 text-xs text-muted-foreground sm:text-sm">
                Global vulnerability tracking and cross-cluster security analytics
              </p>
            </div>
          </div>
          {userMenu}
        </header>

        <SeverityCards totals={globalData.severity_totals} />

        <div className="grid gap-5 lg:grid-cols-3">
          <Panel title="Fleet Trend (30 Days)" icon={Activity} className="lg:col-span-2">
            <TrendChart points={globalTrends} />
          </Panel>
          <Panel title="Cluster Risk Ranking" icon={Server} detail={`${clusters.length} total`}>
            <div className="scrollbar-thin max-h-[280px] flex-1 space-y-2 overflow-y-auto pr-1">
              {globalData.vulnerable_clusters?.map((cluster) => (
                <PanelRow
                  key={cluster.name}
                  title={cluster.name}
                  onClick={() => onSelectCluster(cluster.name)}
                >
                  <SeverityBadges counts={{ critical: cluster.critical, high: cluster.high }} />
                </PanelRow>
              ))}
            </div>
          </Panel>
        </div>

        {/* Clusters Directory */}
        <div>
          <div className="mb-4 flex items-center justify-between">
            <div className="flex items-center gap-2">
              <Server className="h-4 w-4 text-primary" />
              <h3 className="text-base font-semibold">Cluster Directory</h3>
            </div>
            <span className="text-xs text-muted-foreground">
              Select a cluster to drill into details
            </span>
          </div>

          <div className="grid grid-cols-1 gap-5 md:grid-cols-2 lg:grid-cols-3">
            {clusters.map((c) => {
              const healthData = clusterHealth.get(c.name)
              const crit = healthData?.critical || 0
              const high = healthData?.high || 0
              const sparklineData = getMiniSparkline(c.name)
              const isHealthy = crit === 0 && high === 0

              return (
                <button
                  key={c.name}
                  onClick={() => onSelectCluster(c.name)}
                  className="group relative flex cursor-pointer flex-col overflow-hidden rounded-2xl border bg-card p-5 text-left transition-all duration-200 hover:border-primary/40 hover:bg-muted/40 hover:shadow-md"
                >
                  <div className="mb-3 flex items-start justify-between gap-2">
                    <div className="min-w-0">
                      <h4 className="truncate text-base font-bold transition-colors group-hover:text-primary">
                        {c.name}
                      </h4>
                      <div className="mt-1 flex items-center gap-1.5 text-xs text-muted-foreground">
                        <span className="h-1.5 w-1.5 rounded-full bg-emerald-500" />
                        <span>{c.syncState || "Fully Synced"}</span>
                      </div>
                    </div>
                    {isHealthy ? (
                      <span className="rounded-full bg-emerald-500/10 p-1 text-emerald-600 dark:text-emerald-400">
                        <ShieldCheck className="h-4 w-4" />
                      </span>
                    ) : (
                      <ArrowUpRight className="h-4 w-4 text-muted-foreground/40 transition-all group-hover:-translate-y-0.5 group-hover:translate-x-0.5 group-hover:text-primary" />
                    )}
                  </div>

                  <div className="my-2 grid grid-cols-2 gap-3 rounded-xl border-y bg-background/30 px-3 py-3">
                    <div>
                      <p className="text-[10px] font-semibold uppercase tracking-wider text-muted-foreground">
                        Critical
                      </p>
                      <p
                        className={`text-xl font-bold ${crit > 0 ? "text-red-500" : "text-muted-foreground/30"}`}
                      >
                        {crit.toLocaleString()}
                      </p>
                    </div>
                    <div>
                      <p className="text-[10px] font-semibold uppercase tracking-wider text-muted-foreground">
                        High
                      </p>
                      <p
                        className={`text-xl font-bold ${high > 0 ? "text-orange-500" : "text-muted-foreground/30"}`}
                      >
                        {high.toLocaleString()}
                      </p>
                    </div>
                  </div>

                  {/* Mini Sparkline */}
                  <div className="mt-2 h-10 w-full opacity-60 transition-opacity group-hover:opacity-100">
                    <ResponsiveContainer width="100%" height="100%">
                      <AreaChart data={sparklineData}>
                        <Area
                          type="monotone"
                          dataKey="value"
                          stroke={crit > 0 ? "#ef4444" : high > 0 ? "#f97316" : "#22c55e"}
                          fill={crit > 0 ? "#ef444420" : high > 0 ? "#f9731620" : "#22c55e20"}
                          strokeWidth={2}
                          isAnimationActive={false}
                        />
                      </AreaChart>
                    </ResponsiveContainer>
                  </div>
                </button>
              )
            })}
          </div>
        </div>
      </div>
    </div>
  )
}

export const GlobalHub = React.memo(GlobalHubInternal)

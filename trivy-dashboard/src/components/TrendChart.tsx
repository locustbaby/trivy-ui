import { useMemo } from "react"
import { Area, AreaChart, CartesianGrid, XAxis, YAxis } from "recharts"
import type { TrendRecord } from "../api/client"
import { Card, CardContent, CardHeader, CardTitle } from "./ui/card"
import {
  ChartContainer,
  ChartLegend,
  ChartLegendContent,
  ChartTooltip,
  ChartTooltipContent,
  type ChartConfig,
} from "./ui/chart"

const CONFIG = {
  critical: { label: "Critical", color: "hsl(var(--severity-critical))" },
  high: { label: "High", color: "hsl(var(--severity-high))" },
} satisfies ChartConfig

const TWO_DAYS = 2 * 24 * 60 * 60 * 1000

const formatDay = (time: number) =>
  new Date(time).toLocaleDateString(undefined, { month: "short", day: "numeric" })
const formatHour = (time: number) =>
  new Date(time).toLocaleTimeString(undefined, { hour: "2-digit", minute: "2-digit" })
const formatTime = (time: number) =>
  new Date(time).toLocaleString(undefined, {
    month: "short",
    day: "numeric",
    hour: "2-digit",
    minute: "2-digit",
  })

export function TrendChart({ points }: { points: TrendRecord[] }) {
  const data = useMemo(
    () => points.map((point) => ({ ...point, time: new Date(point.timestamp).getTime() })),
    [points],
  )
  // The server records one point an hour; a single point draws nothing.
  if (data.length < 2) return null
  const span = data[data.length - 1].time - data[0].time
  return (
    <Card>
      <CardHeader>
        <CardTitle>Last 30 days</CardTitle>
      </CardHeader>
      <CardContent>
        <ChartContainer config={CONFIG} className="aspect-auto h-56 w-full">
          <AreaChart data={data}>
            <CartesianGrid vertical={false} />
            <XAxis
              dataKey="time"
              type="number"
              scale="time"
              domain={["dataMin", "dataMax"]}
              tickFormatter={span < TWO_DAYS ? formatHour : formatDay}
              tickLine={false}
              axisLine={false}
              tickMargin={8}
              minTickGap={40}
            />
            <YAxis
              tickLine={false}
              axisLine={false}
              tickMargin={8}
              width={48}
              allowDecimals={false}
            />
            <ChartTooltip
              content={
                <ChartTooltipContent
                  indicator="line"
                  labelFormatter={(_, [point]) => formatTime(Number(point.payload.time))}
                />
              }
            />
            {(["critical", "high"] as const).map((key) => (
              <Area
                key={key}
                dataKey={key}
                type="monotone"
                stroke={`var(--color-${key})`}
                fill={`var(--color-${key})`}
                fillOpacity={0.1}
                strokeWidth={2}
                isAnimationActive={false}
              />
            ))}
            <ChartLegend content={<ChartLegendContent />} />
          </AreaChart>
        </ChartContainer>
      </CardContent>
    </Card>
  )
}

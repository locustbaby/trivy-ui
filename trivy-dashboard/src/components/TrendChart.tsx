import { useMemo } from "react"
import {
  Area,
  AreaChart,
  CartesianGrid,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts"
import type { TrendRecord } from "../api/client"

const SERIES = [
  { key: "critical", name: "Critical", color: "#ef4444" },
  { key: "high", name: "High", color: "#f97316" },
]
const AXIS = {
  axisLine: false,
  tickLine: false,
  tick: { fontSize: 12 },
  stroke: "currentColor",
  className: "text-muted-foreground",
}

const formatDay = (time: number) =>
  new Date(time).toLocaleDateString(undefined, { month: "short", day: "numeric" })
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
  if (data.length < 2) {
    return (
      <p className="flex h-[280px] items-center justify-center text-sm text-muted-foreground">
        The trend appears after two hourly records
      </p>
    )
  }
  return (
    <div className="h-[280px] w-full">
      <ResponsiveContainer width="100%" height="100%">
        <AreaChart data={data} margin={{ top: 10, right: 10, left: -10, bottom: 0 }}>
          <defs>
            {SERIES.map(({ key, color }) => (
              <linearGradient key={key} id={`trend-${key}`} x1="0" y1="0" x2="0" y2="1">
                <stop offset="5%" stopColor={color} stopOpacity={0.35} />
                <stop offset="95%" stopColor={color} stopOpacity={0} />
              </linearGradient>
            ))}
          </defs>
          <CartesianGrid
            strokeDasharray="3 3"
            vertical={false}
            stroke="currentColor"
            className="text-muted-foreground/20"
          />
          <XAxis
            {...AXIS}
            dataKey="time"
            type="number"
            scale="time"
            domain={["dataMin", "dataMax"]}
            tickFormatter={formatDay}
            minTickGap={40}
          />
          <YAxis {...AXIS} allowDecimals={false} />
          <Tooltip
            labelFormatter={(label) => formatTime(Number(label))}
            contentStyle={{
              backgroundColor: "hsl(var(--card))",
              borderColor: "hsl(var(--border))",
              borderRadius: 12,
            }}
          />
          {SERIES.map(({ key, name, color }) => (
            <Area
              key={key}
              type="monotone"
              dataKey={key}
              name={name}
              stroke={color}
              fill={`url(#trend-${key})`}
              strokeWidth={2}
              isAnimationActive={false}
            />
          ))}
        </AreaChart>
      </ResponsiveContainer>
    </div>
  )
}

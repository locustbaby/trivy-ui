import { type ClassValue, clsx } from "clsx"
import { twMerge } from "tailwind-merge"

export function cn(...inputs: ClassValue[]) {
  return twMerge(clsx(inputs))
}

/** A pressed filter, more visible than the default of a toggle. */
export const PRESSED =
  "data-[state=on]:border-primary data-[state=on]:bg-primary/10 data-[state=on]:text-foreground"

const RELATIVE_TIME = new Intl.RelativeTimeFormat("en", { numeric: "auto", style: "narrow" })

export function timeAgo(value: string): string {
  const minutes = Math.round((new Date(value).getTime() - Date.now()) / 60_000)
  if (minutes > -60) return RELATIVE_TIME.format(minutes, "minute")
  if (minutes > -24 * 60) return RELATIVE_TIME.format(Math.round(minutes / 60), "hour")
  return RELATIVE_TIME.format(Math.round(minutes / 1440), "day")
}

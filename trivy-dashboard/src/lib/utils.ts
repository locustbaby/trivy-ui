import { type ClassValue, clsx } from "clsx"
import { twMerge } from "tailwind-merge"

export function cn(...inputs: ClassValue[]) {
  return twMerge(clsx(inputs))
}

export function errorMessage(error: unknown): string {
  return error instanceof Error ? error.message : "Request failed"
}

export function isAbort(error: unknown): boolean {
  return error instanceof Error && error.name === "AbortError"
}

const RELATIVE_TIME = new Intl.RelativeTimeFormat("en", { numeric: "auto", style: "narrow" })

export function timeAgo(value: string): string {
  const minutes = Math.round((new Date(value).getTime() - Date.now()) / 60_000)
  if (minutes > -60) return RELATIVE_TIME.format(minutes, "minute")
  if (minutes > -24 * 60) return RELATIVE_TIME.format(Math.round(minutes / 60), "hour")
  return RELATIVE_TIME.format(Math.round(minutes / 1440), "day")
}

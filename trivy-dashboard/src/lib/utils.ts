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

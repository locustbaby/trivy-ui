import type { Cluster } from "../api/client"

const LABELS: Record<string, string> = {
  FullySynced: "Synced",
  Syncing: "Syncing",
  SyncFailed: "Sync failed",
  Cached: "Cached",
}

export function syncLabel({ syncState = "Cached" }: Cluster): string {
  return LABELS[syncState] ?? syncState
}

export const syncFailed = ({ syncState }: Cluster) =>
  syncState === "SyncFailed" || syncState === "Unavailable" || syncState === "Degraded"

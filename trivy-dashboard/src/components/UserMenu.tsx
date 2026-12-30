import { useRef } from "react"
import { LogOut, UserRound, X } from "lucide-react"
import { CLUSTER_SCOPED_NAMESPACE, type AuthMe, type Permission } from "../api/client"
import { reportTypeStyle } from "../lib/reportTypes"
import { cn } from "../lib/utils"
import { Button } from "./ui/button"

function describeNamespace(namespace: string): string {
  if (namespace === "*") return "All namespaces"
  if (namespace === CLUSTER_SCOPED_NAMESPACE) return "Cluster level"
  return namespace
}

function PermissionTable({ permissions }: { permissions: Permission[] }) {
  const cell = "truncate px-4 py-2.5 text-left"
  return (
    <table className="w-full table-fixed text-sm">
      <thead className="text-xs text-muted-foreground">
        <tr className="border-b">
          <th className={cell}>Cluster</th>
          <th className={cell}>Namespace</th>
          <th className={cell}>Reports</th>
          <th className={cell}>Access</th>
        </tr>
      </thead>
      <tbody>
        {permissions.map((permission) => (
          <tr key={Object.values(permission).join("/")} className="border-b last:border-b-0">
            <td className={cell}>
              {permission.cluster === "*" ? "All clusters" : permission.cluster}
            </td>
            <td className={cell}>{describeNamespace(permission.namespace)}</td>
            <td className={cell}>
              {permission.reportType === "*"
                ? "All types"
                : reportTypeStyle(permission.reportType).title}
            </td>
            <td className={cell}>
              <span
                className={cn(
                  "rounded-full px-2 py-0.5 text-xs font-medium",
                  permission.effect === "deny"
                    ? "bg-red-500/10 text-red-600 dark:text-red-400"
                    : "bg-emerald-500/10 text-emerald-600 dark:text-emerald-400",
                )}
              >
                {permission.effect === "deny" ? "Denied" : "Allowed"}
              </span>
            </td>
          </tr>
        ))}
      </tbody>
    </table>
  )
}

export function UserMenu({ user, onLogout }: { user: AuthMe; onLogout: () => void }) {
  const dialog = useRef<HTMLDialogElement>(null)
  return (
    <div className="flex items-center gap-1">
      <Button
        variant="outline"
        size="sm"
        className="min-w-0 flex-1 justify-start gap-2"
        title="Show my access"
        onClick={() => dialog.current?.showModal()}
      >
        <UserRound className="h-4 w-4 shrink-0" />
        <span className="truncate">{user.username}</span>
      </Button>
      <Button variant="outline" size="sm" aria-label="Sign out" title="Sign out" onClick={onLogout}>
        <LogOut className="h-4 w-4" />
      </Button>
      <dialog
        ref={dialog}
        aria-labelledby="access-title"
        onClick={(event) => event.target === dialog.current && dialog.current.close()}
        className="w-full max-w-2xl rounded-2xl border bg-card p-0 text-foreground shadow-2xl backdrop:bg-black/60 backdrop:backdrop-blur-sm"
      >
        <header className="flex items-start justify-between gap-3 border-b py-3 pl-4 pr-2">
          <div className="min-w-0">
            <h2 id="access-title" className="font-semibold">
              My access
            </h2>
            <p className="break-words text-muted-foreground">
              {[user.username, ...(user.groups ?? [])].join(", ")}
            </p>
          </div>
          <Button
            variant="ghost"
            size="icon"
            className="h-8 w-8 shrink-0 rounded-full"
            aria-label="Close"
            onClick={() => dialog.current?.close()}
          >
            <X className="h-4 w-4" />
          </Button>
        </header>
        <PermissionTable permissions={user.permissions ?? []} />
      </dialog>
    </div>
  )
}

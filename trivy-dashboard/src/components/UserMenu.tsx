import { LogOut, UserRound } from "lucide-react"
import { CLUSTER_SCOPED_NAMESPACE, type AuthMe, type Permission } from "../api/client"
import { reportTypeStyle } from "../lib/reportTypes"
import { cn } from "../lib/utils"
import { Button } from "./ui/button"
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogHeader,
  DialogTitle,
  DialogTrigger,
} from "./ui/dialog"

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
  return (
    <div className="flex items-center gap-1">
      <Dialog>
        <DialogTrigger asChild>
          <Button
            variant="outline"
            size="sm"
            className="min-w-0 flex-1 justify-start gap-2"
            title="Show my access"
          >
            <UserRound className="h-4 w-4 shrink-0" />
            <span className="truncate">{user.username}</span>
          </Button>
        </DialogTrigger>
        <DialogContent className="max-w-2xl gap-0 bg-card p-0 sm:rounded-2xl">
          <DialogHeader className="border-b py-3 pl-4 pr-10">
            <DialogTitle className="text-base">My access</DialogTitle>
            <DialogDescription className="break-words">
              {[user.username, ...(user.groups ?? [])].join(", ")}
            </DialogDescription>
          </DialogHeader>
          <PermissionTable permissions={user.permissions ?? []} />
        </DialogContent>
      </Dialog>
      <Button variant="outline" size="sm" aria-label="Sign out" title="Sign out" onClick={onLogout}>
        <LogOut className="h-4 w-4" />
      </Button>
    </div>
  )
}

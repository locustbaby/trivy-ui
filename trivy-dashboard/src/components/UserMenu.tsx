import { useState } from "react"
import { ChevronsUpDown, KeyRound, LogOut, UserRound } from "lucide-react"
import { CLUSTER_SCOPED_NAMESPACE, type AuthMe, type Permission } from "../api/client"
import { reportTypeStyle } from "../lib/reportTypes"
import { Badge } from "./ui/badge"
import { Dialog, DialogContent, DialogDescription, DialogHeader, DialogTitle } from "./ui/dialog"
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuTrigger,
} from "./ui/dropdown-menu"
import { SidebarMenu, SidebarMenuButton, SidebarMenuItem } from "./ui/sidebar"
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "./ui/table"

function describeNamespace(namespace: string): string {
  if (namespace === "*") return "All namespaces"
  if (namespace === CLUSTER_SCOPED_NAMESPACE) return "Cluster level"
  return namespace
}

function PermissionTable({ permissions }: { permissions: Permission[] }) {
  return (
    <Table>
      <TableHeader>
        <TableRow>
          <TableHead>Cluster</TableHead>
          <TableHead>Namespace</TableHead>
          <TableHead>Reports</TableHead>
          <TableHead>Access</TableHead>
        </TableRow>
      </TableHeader>
      <TableBody>
        {permissions.map((permission) => (
          <TableRow key={Object.values(permission).join("/")}>
            <TableCell>
              {permission.cluster === "*" ? "All clusters" : permission.cluster}
            </TableCell>
            <TableCell>{describeNamespace(permission.namespace)}</TableCell>
            <TableCell>
              {permission.reportType === "*"
                ? "All types"
                : reportTypeStyle(permission.reportType).title}
            </TableCell>
            <TableCell>
              {permission.effect === "deny" ? (
                <Badge variant="outline">Denied</Badge>
              ) : (
                <Badge variant="secondary">Allowed</Badge>
              )}
            </TableCell>
          </TableRow>
        ))}
      </TableBody>
    </Table>
  )
}

export function UserMenu({ user, onLogout }: { user: AuthMe; onLogout: () => void }) {
  const [accessOpen, setAccessOpen] = useState(false)
  return (
    <SidebarMenu>
      <SidebarMenuItem>
        <DropdownMenu>
          <DropdownMenuTrigger asChild>
            <SidebarMenuButton title={user.username} aria-label="Account">
              <UserRound />
              <span className="flex-1 truncate">{user.username}</span>
              <ChevronsUpDown />
            </SidebarMenuButton>
          </DropdownMenuTrigger>
          <DropdownMenuContent side="top" align="start" className="min-w-56">
            <DropdownMenuItem onSelect={() => setAccessOpen(true)}>
              <KeyRound />
              My access
            </DropdownMenuItem>
            <DropdownMenuItem onSelect={onLogout}>
              <LogOut />
              Sign out
            </DropdownMenuItem>
          </DropdownMenuContent>
        </DropdownMenu>
      </SidebarMenuItem>
      <Dialog open={accessOpen} onOpenChange={setAccessOpen}>
        <DialogContent className="max-w-2xl">
          <DialogHeader>
            <DialogTitle>My access</DialogTitle>
            <DialogDescription className="break-words">
              {[user.username, ...(user.groups ?? [])].join(", ")}
            </DialogDescription>
          </DialogHeader>
          <PermissionTable permissions={user.permissions ?? []} />
        </DialogContent>
      </Dialog>
    </SidebarMenu>
  )
}

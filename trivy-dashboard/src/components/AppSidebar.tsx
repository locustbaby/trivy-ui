import { useEffect, useRef, useState } from "react"
import {
  Bug,
  Container,
  Globe,
  Layers,
  LayoutDashboard,
  Shield,
  type LucideIcon,
} from "lucide-react"
import {
  CLUSTER_SCOPED_NAMESPACE,
  type AuthMe,
  type Cluster,
  type NamespaceSummary,
} from "../api/client"
import { severityBadge } from "../lib/severity"
import { ALL_NAMESPACES, type Page } from "../lib/useView"
import { cn } from "../lib/utils"
import { ClusterSwitcher } from "./ClusterSwitcher"
import { UserMenu } from "./UserMenu"
import {
  Sidebar,
  SidebarContent,
  SidebarFooter,
  SidebarGroup,
  SidebarGroupContent,
  SidebarGroupLabel,
  SidebarHeader,
  SidebarInput,
  SidebarMenu,
  SidebarMenuBadge,
  SidebarMenuButton,
  SidebarMenuItem,
  SidebarRail,
  useSidebar,
} from "./ui/sidebar"

const FILTER_FROM = 8

interface NavItemProps {
  label: string
  icon?: LucideIcon
  selected: boolean
  risk?: NamespaceSummary
  onClick: () => void
}

function NavItem({ label, icon: Icon, selected, risk, onClick }: NavItemProps) {
  // One number per place: the count of its worst severity.
  const worst = risk && (risk.critical > 0 ? "critical" : "high")
  const ref = useRef<HTMLButtonElement>(null)
  const opened = useRef(false)
  useEffect(() => {
    // Centred at first, because the entries above may still be loading.
    if (selected) ref.current?.scrollIntoView({ block: opened.current ? "nearest" : "center" })
    opened.current = true
  }, [selected])
  return (
    <SidebarMenuItem>
      <SidebarMenuButton
        ref={ref}
        isActive={selected}
        aria-current={selected ? "page" : undefined}
        tooltip={label}
        // Names of namespaces can be cut off.
        title={Icon ? undefined : label}
        onClick={onClick}
        className={cn(
          "data-[active=true]:bg-primary data-[active=true]:text-primary-foreground data-[active=true]:shadow-sm",
          worst && "pr-14",
        )}
      >
        {Icon && <Icon />}
        <span>{label}</span>
      </SidebarMenuButton>
      {worst && (
        <SidebarMenuBadge
          className={cn(
            "right-1.5 px-1.5",
            selected
              ? "text-primary-foreground peer-hover/menu-button:text-primary-foreground peer-data-[active=true]/menu-button:text-primary-foreground"
              : severityBadge(worst),
          )}
        >
          {risk[worst].toLocaleString()}
          <span className="sr-only"> {worst}</span>
        </SidebarMenuBadge>
      )}
    </SidebarMenuItem>
  )
}

interface AppSidebarProps {
  clusters: Cluster[]
  namespaces: string[]
  hasClusterLevel: boolean
  risks: NamespaceSummary[]
  selectedCluster?: string
  selectedNamespaces?: string[]
  selectedPage?: Page
  user?: AuthMe
  onLogout: () => void
  onSelectCluster: (cluster?: string) => void
  onSelectNamespaces: (namespaces?: string[]) => void
  onSelectPage: (page: Page) => void
}

export function AppSidebar({
  clusters,
  namespaces,
  hasClusterLevel,
  risks,
  selectedCluster,
  selectedNamespaces,
  selectedPage,
  user,
  onLogout,
  onSelectCluster,
  onSelectNamespaces,
  onSelectPage,
}: AppSidebarProps) {
  const { setOpenMobile } = useSidebar()
  const [filter, setFilter] = useState("")
  const riskByNamespace = new Map(
    risks.map((risk) => [risk.name || CLUSTER_SCOPED_NAMESPACE, risk]),
  )
  const shownNamespaces = namespaces.filter((name) => name.includes(filter.trim().toLowerCase()))
  const isSelected = (name: string) => selectedNamespaces?.includes(name) ?? false
  const openPage = (page: Page) => {
    onSelectPage(page)
    setOpenMobile(false)
  }
  const open = (target?: string[]) => {
    onSelectNamespaces(target)
    setOpenMobile(false)
  }

  return (
    <Sidebar collapsible="icon">
      <SidebarHeader>
        <SidebarMenu>
          <SidebarMenuItem>
            <SidebarMenuButton
              size="lg"
              title="Trivy UI"
              onClick={() => {
                onSelectCluster(undefined)
                setOpenMobile(false)
              }}
            >
              <span className="flex aspect-square size-8 items-center justify-center rounded-lg bg-primary text-primary-foreground">
                <Shield className="size-4" />
              </span>
              <span className="font-semibold">Trivy UI</span>
            </SidebarMenuButton>
          </SidebarMenuItem>
          {clusters.length > 1 && (
            <SidebarMenuItem>
              <ClusterSwitcher
                clusters={clusters}
                selected={selectedCluster}
                onSelect={onSelectCluster}
              />
            </SidebarMenuItem>
          )}
        </SidebarMenu>
      </SidebarHeader>

      <SidebarContent>
        <SidebarGroup>
          <SidebarMenu>
            <NavItem
              label="Overview"
              icon={LayoutDashboard}
              selected={!selectedNamespaces && !selectedPage}
              onClick={() => open(undefined)}
            />
            <NavItem
              label="Vulnerabilities"
              icon={Bug}
              selected={selectedPage === "vulnerabilities"}
              onClick={() => openPage("vulnerabilities")}
            />
            <NavItem
              label="Images"
              icon={Container}
              selected={selectedPage === "images"}
              onClick={() => openPage("images")}
            />
            {selectedCluster && (
              <NavItem
                label="All namespaces"
                icon={Layers}
                selected={isSelected(ALL_NAMESPACES)}
                onClick={() => open([ALL_NAMESPACES])}
              />
            )}
            {selectedCluster && hasClusterLevel && (
              <NavItem
                label="Cluster level"
                icon={Globe}
                selected={isSelected(CLUSTER_SCOPED_NAMESPACE)}
                risk={riskByNamespace.get(CLUSTER_SCOPED_NAMESPACE)}
                onClick={() => open([CLUSTER_SCOPED_NAMESPACE])}
              />
            )}
          </SidebarMenu>
        </SidebarGroup>

        {selectedCluster && (
          <SidebarGroup className="group-data-[collapsible=icon]:hidden">
            <SidebarGroupLabel>Namespaces</SidebarGroupLabel>
            <SidebarGroupContent className="space-y-2">
              {namespaces.length > FILTER_FROM && (
                <SidebarInput
                  type="search"
                  aria-label="Filter namespaces"
                  placeholder="Filter"
                  value={filter}
                  onChange={(event) => setFilter(event.target.value)}
                />
              )}
              <SidebarMenu>
                {shownNamespaces.map((name) => (
                  <NavItem
                    key={name}
                    label={name}
                    selected={isSelected(name)}
                    risk={riskByNamespace.get(name)}
                    onClick={() => open([name])}
                  />
                ))}
              </SidebarMenu>
            </SidebarGroupContent>
          </SidebarGroup>
        )}
      </SidebarContent>

      {user?.username && (
        <SidebarFooter>
          <UserMenu user={user} onLogout={onLogout} />
        </SidebarFooter>
      )}
      <SidebarRail />
    </Sidebar>
  )
}

import {
  ChevronLeft,
  Folder,
  Globe,
  GripVertical,
  LayoutDashboard,
  Menu,
  Moon,
  Search,
  Server,
  Shield,
  Sun,
  type LucideIcon,
} from "lucide-react"
import { getSeverityBadgeColor } from "@/lib/severity"
import { cn } from "@/lib/utils"
import { ALL_NAMESPACES } from "@/lib/useView"
import { Combobox } from "./ui/combobox"
import { Sheet, SheetContent, SheetTitle } from "./ui/sheet"
import { CLUSTER_SCOPED_NAMESPACE, type Cluster, type NamespaceSummary } from "../api/client"
import { useState, useEffect, useMemo, useRef, useCallback, type ReactNode } from "react"

interface SidebarProps {
  clusters: Cluster[]
  namespaces: string[]
  hasClusterLevel: boolean
  risks: NamespaceSummary[]
  selectedCluster: string
  selectedNamespaces?: string[]
  userMenu?: ReactNode
  onSelectCluster: (cluster?: string) => void
  onSelectNamespaces: (namespaces?: string[]) => void
}

const FILTER_FROM = 8

const DEFAULT_SIDEBAR_WIDTH = 280
const MIN_SIDEBAR_WIDTH = 220
const MAX_SIDEBAR_WIDTH = 480
const SIDEBAR_WIDTH_KEY = "trivy-ui-sidebar-width"

function getInitialTheme(): boolean {
  if (typeof window === "undefined") return false
  const savedTheme = localStorage.getItem("theme")
  if (savedTheme === "dark") return true
  if (savedTheme === "light") return false
  return window.matchMedia("(prefers-color-scheme: dark)").matches
}

function getInitialWidth(): number {
  if (typeof window === "undefined") return DEFAULT_SIDEBAR_WIDTH
  const saved = localStorage.getItem(SIDEBAR_WIDTH_KEY)
  const parsed = saved ? parseInt(saved, 10) : NaN
  return !isNaN(parsed) && parsed >= MIN_SIDEBAR_WIDTH && parsed <= MAX_SIDEBAR_WIDTH
    ? parsed
    : DEFAULT_SIDEBAR_WIDTH
}

interface NavItemProps {
  label: string
  icon?: LucideIcon
  selected: boolean
  collapsed: boolean
  risk?: NamespaceSummary
  onClick: () => void
}

function NavItem({ label, icon: Icon, selected, collapsed, risk, onClick }: NavItemProps) {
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
    <button
      ref={ref}
      type="button"
      onClick={onClick}
      aria-current={selected ? "page" : undefined}
      title={risk ? `${label}: ${risk.critical} critical, ${risk.high} high` : label}
      className={cn(
        "flex w-full items-center gap-2.5 rounded-xl px-2.5 py-1.5 text-sm outline-none transition-all duration-150 focus-visible:ring-2 focus-visible:ring-primary/50",
        collapsed && "justify-center px-1.5",
        selected
          ? "bg-gradient-to-r from-primary to-primary/85 font-medium text-primary-foreground shadow-md shadow-primary/20"
          : "text-foreground/80 hover:bg-muted/70 hover:text-foreground",
      )}
    >
      {Icon && (
        <span className={cn("shrink-0 rounded-lg p-1.5", selected ? "bg-white/20" : "bg-muted")}>
          <Icon className={cn("h-3.5 w-3.5", !selected && "text-primary")} />
        </span>
      )}
      {!collapsed && <span className="min-w-0 flex-1 truncate text-left">{label}</span>}
      {!collapsed && worst && risk && (
        <span
          className={cn(
            "shrink-0 rounded-full px-1.5 py-0.5 text-[10px] font-semibold tabular-nums",
            selected ? "bg-white/20" : getSeverityBadgeColor(worst),
          )}
        >
          {risk[worst].toLocaleString()}
        </span>
      )}
    </button>
  )
}

export function Sidebar({
  clusters,
  namespaces,
  hasClusterLevel,
  risks,
  selectedCluster,
  selectedNamespaces,
  userMenu,
  onSelectCluster,
  onSelectNamespaces,
}: SidebarProps) {
  const isSingleClusterMode = clusters.length <= 1
  const [isDark, setIsDark] = useState(getInitialTheme)
  const [isCollapsed, setIsCollapsed] = useState(false)
  const [isMobileOpen, setIsMobileOpen] = useState(false)
  const [sidebarWidth, setSidebarWidth] = useState(getInitialWidth)
  const [isResizing, setIsResizing] = useState(false)
  const [filter, setFilter] = useState("")
  const isDraggingRef = useRef(false)

  useEffect(() => {
    if (isDark) {
      document.documentElement.classList.add("dark")
    } else {
      document.documentElement.classList.remove("dark")
    }
    localStorage.setItem("theme", isDark ? "dark" : "light")
  }, [isDark])

  // Close mobile sidebar on resize
  useEffect(() => {
    const handleResize = () => {
      if (window.innerWidth >= 768) {
        setIsMobileOpen(false)
      }
    }
    window.addEventListener("resize", handleResize)
    return () => window.removeEventListener("resize", handleResize)
  }, [])

  // Drag handle to resize sidebar
  const handleMouseDown = useCallback(
    (e: React.MouseEvent) => {
      if (isCollapsed) return
      e.preventDefault()
      isDraggingRef.current = true
      setIsResizing(true)
      document.body.style.cursor = "col-resize"
      document.body.style.userSelect = "none"

      const handleMouseMove = (event: MouseEvent) => {
        if (!isDraggingRef.current) return
        const newWidth = Math.min(Math.max(event.clientX, MIN_SIDEBAR_WIDTH), MAX_SIDEBAR_WIDTH)
        setSidebarWidth(newWidth)
      }

      const handleMouseUp = () => {
        if (!isDraggingRef.current) return
        isDraggingRef.current = false
        setIsResizing(false)
        document.body.style.cursor = ""
        document.body.style.userSelect = ""
        setSidebarWidth((w) => {
          localStorage.setItem(SIDEBAR_WIDTH_KEY, String(w))
          return w
        })
        window.removeEventListener("mousemove", handleMouseMove)
        window.removeEventListener("mouseup", handleMouseUp)
      }

      window.addEventListener("mousemove", handleMouseMove)
      window.addEventListener("mouseup", handleMouseUp)
    },
    [isCollapsed],
  )

  const handleResetWidth = useCallback(() => {
    setSidebarWidth(DEFAULT_SIDEBAR_WIDTH)
    localStorage.setItem(SIDEBAR_WIDTH_KEY, String(DEFAULT_SIDEBAR_WIDTH))
  }, [])

  const clusterOptions = useMemo(
    () =>
      clusters.length > 1
        ? [
            { value: "all", label: "🌐 All Clusters" },
            ...clusters.map((c) => ({ value: c.name, label: c.name })),
          ]
        : clusters.map((c) => ({ value: c.name, label: c.name })),
    [clusters],
  )

  const riskByNamespace = new Map(
    risks.map((risk) => [risk.name || CLUSTER_SCOPED_NAMESPACE, risk]),
  )
  const shownNamespaces = namespaces.filter((name) => name.includes(filter.trim().toLowerCase()))
  const isSelected = (name: string) => selectedNamespaces?.includes(name) ?? false
  const open = (target?: string[]) => {
    onSelectNamespaces(target)
    setIsMobileOpen(false)
  }

  const currentClusterObj = clusters.find((c) => c.name === selectedCluster)
  const syncState = currentClusterObj?.syncState || "Cached"

  const syncStateConfig = {
    FullySynced: { color: "bg-green-500", text: "Fully Synced" },
    Syncing: { color: "bg-blue-500 animate-pulse", text: "Syncing..." },
    SyncFailed: { color: "bg-red-500 animate-pulse", text: "Sync Failed" },
    Cached: { color: "bg-gray-400", text: "Cached Snapshot" },
  }[syncState as "FullySynced" | "Syncing" | "SyncFailed" | "Cached"] || {
    color: "bg-gray-400",
    text: "Cached",
  }

  const sidebarContent = (
    <>
      {/* Logo Section */}
      <div className="flex h-16 items-center justify-between border-b bg-gradient-to-r from-primary/10 to-purple-500/10 pl-4 pr-10 md:pr-4">
        <button
          onClick={() => open(undefined)}
          className={cn(
            "flex items-center gap-3 rounded-xl text-left outline-none ring-offset-background transition-opacity focus-visible:ring-2 focus-visible:ring-ring focus-visible:ring-offset-2",
            !selectedNamespaces ? "opacity-100" : "hover:opacity-80",
          )}
          title="Go to Overview"
        >
          <div className="rounded-xl bg-gradient-to-br from-primary to-purple-600 p-2 shadow-lg shadow-primary/25">
            <Shield className="h-5 w-5 text-white" />
          </div>
          {!isCollapsed && (
            <div>
              <h1 className="bg-gradient-to-r from-primary to-purple-600 bg-clip-text text-base font-bold leading-tight text-transparent">
                Trivy UI
              </h1>
              <p className="text-[10px] font-medium text-muted-foreground">Security Dashboard</p>
            </div>
          )}
        </button>
        <div className="flex items-center gap-1">
          <button
            onClick={() => setIsDark(!isDark)}
            className="rounded-lg p-1.5 transition-colors hover:bg-muted"
            title={isDark ? "Switch to light mode" : "Switch to dark mode"}
          >
            {isDark ? (
              <Sun className="h-4 w-4 text-yellow-500" />
            ) : (
              <Moon className="h-4 w-4 text-slate-600" />
            )}
          </button>
          {/* Collapse button - desktop only */}
          <button
            onClick={() => setIsCollapsed(!isCollapsed)}
            className="hidden rounded-lg p-1.5 transition-colors hover:bg-muted md:flex"
            title={isCollapsed ? "Expand sidebar" : "Collapse sidebar"}
          >
            <ChevronLeft
              className={cn("h-4 w-4 transition-transform", isCollapsed && "rotate-180")}
            />
          </button>
        </div>
      </div>

      <div className="scrollbar-thin flex-1 space-y-4 overflow-y-auto p-3">
        {/* Cluster Selection */}
        {!isSingleClusterMode && (
          <div>
            <label
              className={cn(
                "mb-1.5 flex items-center gap-1.5 text-[11px] font-semibold uppercase tracking-wider text-muted-foreground",
                isCollapsed && "justify-center",
              )}
            >
              <Server className="h-3 w-3" />
              {!isCollapsed && "Cluster"}
            </label>
            {isCollapsed ? (
              <div className="flex justify-center">
                <div
                  className="rounded-lg bg-muted p-2"
                  title={selectedCluster || "Select cluster"}
                >
                  <Server className="h-4 w-4" />
                </div>
              </div>
            ) : (
              <Combobox
                options={clusterOptions}
                value={selectedCluster}
                onValueChange={(value) => onSelectCluster(value === "all" ? undefined : value)}
                label="Select cluster"
              />
            )}
          </div>
        )}

        <nav className="space-y-1">
          <NavItem
            label="Overview"
            icon={LayoutDashboard}
            selected={!selectedNamespaces}
            collapsed={isCollapsed}
            onClick={() => open(undefined)}
          />
          {hasClusterLevel && (
            <NavItem
              label="Cluster level"
              icon={Globe}
              selected={isSelected(CLUSTER_SCOPED_NAMESPACE)}
              collapsed={isCollapsed}
              risk={riskByNamespace.get(CLUSTER_SCOPED_NAMESPACE)}
              onClick={() => open([CLUSTER_SCOPED_NAMESPACE])}
            />
          )}
        </nav>

        {isCollapsed ? (
          <NavItem
            label="All namespaces"
            icon={Folder}
            selected={isSelected(ALL_NAMESPACES)}
            collapsed
            onClick={() => open([ALL_NAMESPACES])}
          />
        ) : (
          <div>
            <h2 className="mb-1.5 flex items-center gap-1.5 text-[11px] font-semibold uppercase tracking-wider text-muted-foreground">
              <Folder className="h-3 w-3" />
              Namespaces
            </h2>
            {namespaces.length > FILTER_FROM && (
              <div className="relative mb-2">
                <Search className="absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-muted-foreground" />
                <input
                  type="search"
                  aria-label="Filter namespaces"
                  placeholder="Filter namespaces..."
                  value={filter}
                  onChange={(event) => setFilter(event.target.value)}
                  className="h-8 w-full rounded-lg border bg-background/80 pl-8 pr-2 text-xs outline-none transition-shadow focus:ring-1 focus:ring-primary/50"
                />
              </div>
            )}
            <nav className="space-y-0.5">
              <NavItem
                label="All"
                selected={isSelected(ALL_NAMESPACES)}
                collapsed={false}
                onClick={() => open([ALL_NAMESPACES])}
              />
              {shownNamespaces.map((name) => (
                <NavItem
                  key={name}
                  label={name}
                  selected={isSelected(name)}
                  collapsed={false}
                  risk={riskByNamespace.get(name)}
                  onClick={() => open([name])}
                />
              ))}
              {shownNamespaces.length === 0 && (
                <p className="px-2 py-3 text-center text-xs text-muted-foreground">
                  No namespaces found
                </p>
              )}
            </nav>
          </div>
        )}
      </div>

      {/* Footer */}
      <div className="space-y-3 border-t p-3">
        {!isCollapsed && userMenu}
        <div
          className={cn(
            "flex items-center gap-2 text-xs text-muted-foreground",
            isCollapsed && "justify-center",
          )}
        >
          <div
            className="flex items-center gap-1.5"
            title={`${syncStateConfig.text}${selectedCluster ? ` (${selectedCluster})` : ""}`}
          >
            <span className={cn("h-2 w-2 flex-shrink-0 rounded-full", syncStateConfig.color)} />
            {!isCollapsed && <span className="truncate">{syncStateConfig.text}</span>}
          </div>
        </div>
      </div>
    </>
  )

  return (
    <>
      {/* Mobile menu button */}
      <button
        onClick={() => setIsMobileOpen(true)}
        className="fixed left-4 top-4 z-50 rounded-lg border bg-card p-2 shadow-lg md:hidden"
        aria-label="Open menu"
      >
        <Menu className="h-5 w-5" />
      </button>

      {/* Desktop sidebar */}
      <div
        style={{ width: isCollapsed ? 64 : sidebarWidth }}
        className={cn(
          "relative hidden h-screen flex-col border-r bg-card/80 backdrop-blur-sm md:flex",
          !isResizing && "transition-[width] duration-200",
        )}
      >
        {sidebarContent}

        {/* Drag handle for resizing sidebar */}
        {!isCollapsed && (
          <div
            onMouseDown={handleMouseDown}
            onDoubleClick={handleResetWidth}
            className={cn(
              "group absolute bottom-0 right-0 top-0 z-20 w-1.5 cursor-col-resize transition-colors hover:bg-primary/50",
              isResizing && "w-1.5 bg-primary",
            )}
            title="Drag to resize sidebar (double-click to reset)"
          >
            <div className="shadow-xs pointer-events-none absolute right-[-6px] top-1/2 -translate-y-1/2 rounded border bg-card p-0.5 opacity-0 transition-opacity group-hover:opacity-100">
              <GripVertical className="h-3 w-3 text-muted-foreground" />
            </div>
          </div>
        )}
      </div>

      <Sheet open={isMobileOpen} onOpenChange={setIsMobileOpen}>
        <SheetContent
          side="left"
          aria-describedby={undefined}
          className="flex w-72 flex-col gap-0 bg-card p-0 md:hidden"
        >
          <SheetTitle className="sr-only">Navigation</SheetTitle>
          {sidebarContent}
        </SheetContent>
      </Sheet>
    </>
  )
}

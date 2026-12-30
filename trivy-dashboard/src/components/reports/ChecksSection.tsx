import { useState, useMemo } from "react"
import { Button } from "../ui/button"
import { Search, ChevronDown, ChevronUp, ChevronsUpDown } from "lucide-react"
import { getSeverityColor, getSeverityBgColor, getSeverityBadgeColor } from "../../lib/severity"

export interface Check {
  checkID?: string
  id?: string
  title?: string
  description?: string
  severity?: string
  category?: string
  success?: boolean
  remediation?: string
  messages?: string[]
}

interface ChecksSectionProps {
  checks: Check[]
}

export function ChecksSection({ checks }: ChecksSectionProps) {
  const [searchQuery, setSearchQuery] = useState("")
  const [severityFilter, setSeverityFilter] = useState<string>("all")
  const [expandedCheck, setExpandedCheck] = useState<string | null>(null)
  const [expandAll, setExpandAll] = useState(false)

  const filteredChecks = useMemo(() => {
    let filtered = checks

    if (severityFilter !== "all") {
      filtered = filtered.filter(
        (c) => (c.severity || "").toLowerCase() === severityFilter.toLowerCase(),
      )
    }

    if (searchQuery.trim()) {
      const query = searchQuery.toLowerCase()
      filtered = filtered.filter((c) => {
        const checkID = (c.checkID || c.id || "").toLowerCase()
        const title = (c.title || "").toLowerCase()
        const description = (c.description || "").toLowerCase()
        const category = (c.category || "").toLowerCase()
        return (
          checkID.includes(query) ||
          title.includes(query) ||
          description.includes(query) ||
          category.includes(query)
        )
      })
    }

    return filtered
  }, [checks, severityFilter, searchQuery])

  const checksBySeverity = useMemo(() => {
    const grouped: Record<string, Check[]> = {
      CRITICAL: [],
      HIGH: [],
      MEDIUM: [],
      LOW: [],
      UNKNOWN: [],
    }

    filteredChecks.forEach((c) => {
      const severity = (c.severity || "UNKNOWN").toUpperCase()
      if (grouped[severity]) {
        grouped[severity].push(c)
      } else {
        grouped.UNKNOWN.push(c)
      }
    })

    return grouped
  }, [filteredChecks])

  const handleToggle = (checkId: string) => {
    if (expandAll) {
      setExpandAll(false)
      setExpandedCheck(checkId)
    } else {
      setExpandedCheck(expandedCheck === checkId ? null : checkId)
    }
  }

  const isExpanded = (checkId: string) => {
    return expandAll || expandedCheck === checkId
  }

  if (checks.length === 0) {
    return null
  }

  return (
    <div className="rounded-xl border bg-card p-5">
      <div className="mb-4 flex items-center justify-between">
        <h3 className="flex items-center gap-2 text-base font-semibold">
          <svg
            className="h-5 w-5 text-primary"
            fill="none"
            viewBox="0 0 24 24"
            stroke="currentColor"
          >
            <path
              strokeLinecap="round"
              strokeLinejoin="round"
              strokeWidth={2}
              d="M9 5H7a2 2 0 00-2 2v12a2 2 0 002 2h10a2 2 0 002-2V7a2 2 0 00-2-2h-2M9 5a2 2 0 002 2h2a2 2 0 002-2M9 5a2 2 0 012-2h2a2 2 0 012 2m-6 9l2 2 4-4"
            />
          </svg>
          Checks
          <span className="ml-2 rounded-full bg-muted px-2 py-0.5 text-xs font-normal text-muted-foreground">
            {filteredChecks.length} / {checks.length}
          </span>
        </h3>
        <Button
          variant="outline"
          size="sm"
          onClick={() => setExpandAll(!expandAll)}
          className="gap-1.5"
        >
          <ChevronsUpDown className="h-4 w-4" />
          {expandAll ? "Collapse All" : "Expand All"}
        </Button>
      </div>

      {/* Filters */}
      <div className="mb-4 flex flex-col gap-3 sm:flex-row">
        <div className="relative flex-1">
          <Search className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 transform text-muted-foreground" />
          <input
            type="text"
            placeholder="Search check ID, title, description..."
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
            className="h-9 w-full rounded-lg border border-input bg-background pl-9 pr-4 text-sm focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary/50"
          />
        </div>
        <div className="flex flex-wrap gap-1">
          {["all", "CRITICAL", "HIGH", "MEDIUM", "LOW"].map((sev) => (
            <Button
              key={sev}
              variant={severityFilter === sev ? "default" : "outline"}
              size="sm"
              onClick={() => setSeverityFilter(sev)}
              className="h-9 px-3 text-xs"
            >
              {sev === "all" ? "All" : sev}
            </Button>
          ))}
        </div>
      </div>

      {/* Checks List */}
      <div className="scrollbar-thin max-h-[500px] space-y-4 overflow-y-auto pr-1">
        {Object.entries(checksBySeverity).map(([severity, checkList]) => {
          if (checkList.length === 0) return null

          return (
            <div key={severity} className="space-y-2">
              <div
                className={`flex items-center justify-between rounded-lg px-3 py-2 ${getSeverityBgColor(severity)}`}
              >
                <span className={`text-sm font-semibold ${getSeverityColor(severity)}`}>
                  {severity} ({checkList.length})
                </span>
              </div>
              <div className="space-y-2">
                {checkList.map((check, index) => {
                  const checkID = check.checkID || check.id || `Check-${severity}-${index}`
                  const expanded = isExpanded(checkID)

                  return (
                    <div
                      key={checkID}
                      className={`rounded-lg border p-4 text-left ${getSeverityBgColor(check.severity || "unknown")} cursor-pointer transition-all duration-200 hover:shadow-md`}
                      onClick={() => handleToggle(checkID)}
                    >
                      <div className="flex items-start justify-between gap-3">
                        <div className="min-w-0 flex-1 text-left">
                          <div className="mb-2 flex flex-wrap items-center gap-2">
                            <span className="text-sm font-bold text-foreground">{checkID}</span>
                            {check.severity && (
                              <span
                                className={`rounded-full px-2 py-0.5 text-xs font-semibold ${getSeverityBadgeColor(check.severity)}`}
                              >
                                {check.severity.toUpperCase()}
                              </span>
                            )}
                          </div>
                          {check.title && (
                            <div className="mb-2 line-clamp-2 text-left text-sm font-medium text-foreground">
                              {check.title}
                            </div>
                          )}
                          {check.category && (
                            <div className="text-left text-xs text-muted-foreground">
                              Category: <span className="font-medium">{check.category}</span>
                            </div>
                          )}
                        </div>
                        <button className="ml-2 flex-shrink-0 rounded p-1 hover:bg-black/5 dark:hover:bg-white/5">
                          {expanded ? (
                            <ChevronUp className="h-4 w-4 text-muted-foreground" />
                          ) : (
                            <ChevronDown className="h-4 w-4 text-muted-foreground" />
                          )}
                        </button>
                      </div>

                      {expanded && (
                        <div className="mt-4 space-y-4 border-t pt-4 text-left">
                          {check.description && (
                            <div className="text-left text-sm leading-relaxed text-foreground">
                              {check.description}
                            </div>
                          )}
                          {check.remediation && (
                            <div className="text-left">
                              <div className="mb-2 text-left text-sm font-semibold text-foreground">
                                Remediation:
                              </div>
                              <div className="rounded-lg bg-muted p-3 text-left text-sm leading-relaxed text-foreground">
                                {check.remediation}
                              </div>
                            </div>
                          )}
                          {check.success !== undefined && (
                            <div className="text-left text-sm text-muted-foreground">
                              <span className="font-semibold">Success: </span>
                              <span
                                className={
                                  check.success
                                    ? "text-green-600 dark:text-green-400"
                                    : "text-red-600 dark:text-red-400"
                                }
                              >
                                {check.success ? "Yes" : "No"}
                              </span>
                            </div>
                          )}
                          {check.messages &&
                            Array.isArray(check.messages) &&
                            check.messages.length > 0 && (
                              <div className="text-left">
                                <div className="mb-2 text-left text-sm font-semibold text-foreground">
                                  Messages:
                                </div>
                                <div className="space-y-2">
                                  {check.messages.map((msg, msgIndex) => (
                                    <div
                                      key={msgIndex}
                                      className="border-l-2 border-primary/30 pl-3 text-left text-sm leading-relaxed text-muted-foreground"
                                    >
                                      {msg}
                                    </div>
                                  ))}
                                </div>
                              </div>
                            )}
                        </div>
                      )}
                    </div>
                  )
                })}
              </div>
            </div>
          )
        })}
      </div>
    </div>
  )
}

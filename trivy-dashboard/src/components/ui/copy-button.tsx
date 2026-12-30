import { useEffect, useState } from "react"
import { Check, Copy, type LucideIcon } from "lucide-react"
import { toast } from "sonner"
import { cn } from "@/lib/utils"

interface CopyButtonProps {
  value: string
  label: string
  icon?: LucideIcon
  className?: string
}

export function CopyButton({ value, label, icon: Icon = Copy, className }: CopyButtonProps) {
  const [copied, setCopied] = useState(false)
  useEffect(() => {
    if (!copied) return
    const timer = window.setTimeout(() => setCopied(false), 1500)
    return () => window.clearTimeout(timer)
  }, [copied])
  const copy = () =>
    // The clipboard is missing on pages served over plain HTTP.
    Promise.resolve(navigator.clipboard?.writeText(value) ?? Promise.reject(new Error()))
      .then(() => setCopied(true))
      .catch(() => toast.error("Could not copy to the clipboard", { id: "copy" }))
  return (
    <button
      type="button"
      onClick={() => void copy()}
      aria-label={label}
      title={label}
      className={cn(
        "inline-flex shrink-0 rounded-md p-1 text-muted-foreground outline-none transition-colors hover:bg-muted hover:text-foreground focus-visible:ring-2 focus-visible:ring-primary/50",
        className,
      )}
    >
      {copied ? (
        <Check className="h-3.5 w-3.5 text-emerald-500" />
      ) : (
        <Icon className="h-3.5 w-3.5" />
      )}
    </button>
  )
}

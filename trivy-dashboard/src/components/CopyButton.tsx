import { useEffect, useState } from "react"
import { Check, Copy, type LucideIcon } from "lucide-react"
import { toast } from "sonner"
import { Button } from "./ui/button"

interface CopyButtonProps {
  value: string
  label: string
  icon?: LucideIcon
}

export function CopyButton({ value, label, icon: Icon = Copy }: CopyButtonProps) {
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
    <Button
      variant="ghost"
      size="icon"
      onClick={() => void copy()}
      aria-label={label}
      title={label}
      className="h-7 w-7 text-muted-foreground"
    >
      {copied ? <Check className="text-severity-none" /> : <Icon />}
    </Button>
  )
}

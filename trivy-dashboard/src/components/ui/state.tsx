import { AlertTriangle, Loader2, Shield } from "lucide-react"
import { Button } from "./button"

export function LoadingState({ label = "Loading..." }: { label?: string }) {
  return (
    <div role="status" className="flex flex-col items-center justify-center gap-4 py-16">
      <Loader2 className="h-10 w-10 animate-spin text-primary" />
      <span className="font-medium text-muted-foreground">{label}</span>
    </div>
  )
}

export function ErrorState({ message, onRetry }: { message: string; onRetry: () => void }) {
  return (
    <div role="alert" className="flex flex-col items-center justify-center gap-4 py-16">
      <AlertTriangle className="h-12 w-12 text-destructive" />
      <span className="font-medium text-destructive">{message}</span>
      <Button onClick={onRetry}>Retry</Button>
    </div>
  )
}

export function EmptyState({ children }: { children: string }) {
  return (
    <div className="flex flex-col items-center justify-center gap-3 rounded-2xl border bg-card/50 py-16">
      <Shield className="h-12 w-12 text-muted-foreground/30" />
      <span className="font-medium text-muted-foreground">{children}</span>
    </div>
  )
}

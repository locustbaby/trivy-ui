import { CircleAlert } from "lucide-react"
import { Alert, AlertDescription, AlertTitle } from "./ui/alert"
import { Button } from "./ui/button"
import { Skeleton } from "./ui/skeleton"

export function LoadingState() {
  return (
    <div role="status" className="flex flex-col gap-4">
      <span className="sr-only">Loading</span>
      <Skeleton className="h-24" />
      <Skeleton className="h-64" />
    </div>
  )
}

export function ErrorState({ message, onRetry }: { message: string; onRetry: () => void }) {
  return (
    <Alert>
      <CircleAlert className="h-4 w-4" />
      <AlertTitle>Could not load</AlertTitle>
      <AlertDescription className="flex flex-col items-start gap-3">
        {message}
        <Button size="sm" onClick={onRetry}>
          Retry
        </Button>
      </AlertDescription>
    </Alert>
  )
}

export function EmptyState({ children }: { children: string }) {
  return <p className="py-12 text-center text-sm text-muted-foreground">{children}</p>
}

import { Component, type ReactNode } from "react"
import { Button } from "./ui/button"
import { Alert, AlertDescription, AlertTitle } from "./ui/alert"
import { CircleAlert } from "lucide-react"

interface Props {
  children: ReactNode
  fallback?: ReactNode
}

interface State {
  hasError: boolean
  error: Error | null
}

export class ErrorBoundary extends Component<Props, State> {
  constructor(props: Props) {
    super(props)
    this.state = { hasError: false, error: null }
  }

  static getDerivedStateFromError(error: Error): State {
    return { hasError: true, error }
  }

  componentDidCatch(error: Error, errorInfo: React.ErrorInfo) {
    console.error("ErrorBoundary caught an error:", error, errorInfo)
  }

  handleRetry = () => {
    this.setState({ hasError: false, error: null })
  }

  render() {
    if (this.state.hasError) {
      if (this.props.fallback) {
        return this.props.fallback
      }

      return (
        <main className="mx-auto max-w-lg p-6">
          <Alert>
            <CircleAlert className="h-4 w-4" />
            <AlertTitle>Something went wrong</AlertTitle>
            <AlertDescription className="flex flex-col items-start gap-3">
              {this.state.error?.message || "An unexpected error occurred"}
              <span className="flex gap-2">
                <Button size="sm" onClick={this.handleRetry}>
                  Try again
                </Button>
                <Button size="sm" variant="outline" onClick={() => window.location.reload()}>
                  Reload page
                </Button>
              </span>
            </AlertDescription>
          </Alert>
        </main>
      )
    }

    return this.props.children
  }
}

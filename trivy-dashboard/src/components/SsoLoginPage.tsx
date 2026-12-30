import { Shield } from "lucide-react"
import { api } from "../api/client"
import { Button } from "./ui/button"

const AUTH_ERRORS: Record<string, string> = {
  rejected: "Sign-in was not completed. Please try again.",
  no_access: "Your account has no access to any report. Ask an administrator to grant you a role.",
  unavailable: "The identity provider cannot be reached. Please try again later.",
}

export function SsoLoginPage() {
  const params = new URLSearchParams(window.location.search)
  const errorCode = params.get("auth_error")
  params.delete("auth_error")
  const query = params.toString()
  const returnTo = window.location.pathname + (query ? `?${query}` : "")

  return (
    <main className="flex min-h-screen items-center justify-center bg-muted/50 p-6">
      <div className="w-full max-w-sm space-y-6 rounded-lg border bg-card p-8 text-center">
        <div className="flex flex-col items-center gap-3">
          <Shield className="h-10 w-10 text-primary" />
          <h1 className="text-xl font-semibold">Trivy UI</h1>
        </div>
        {errorCode && (
          <p role="alert" className="text-sm text-destructive">
            {AUTH_ERRORS[errorCode] ?? AUTH_ERRORS.rejected}
          </p>
        )}
        <Button
          className="w-full"
          onClick={() => window.location.assign(api.oidcLoginUrl(returnTo))}
        >
          Sign in with SSO
        </Button>
      </div>
    </main>
  )
}

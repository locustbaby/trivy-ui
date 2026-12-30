import { useCallback, useEffect, useState } from "react"
import { toast } from "sonner"
import { Dashboard } from "./components/Dashboard"
import { ErrorBoundary } from "./components/ErrorBoundary"
import { LoginPage } from "./components/LoginPage"
import { api, ApiError, type AuthMe } from "./api/client"
import { queryClient } from "./lib/queries"
import { CustomErrorPage } from "./components/CustomErrorPage"
import { Toaster } from "./components/ui/toaster"

function App() {
  const [state, setState] = useState<"loading" | "login" | "ready" | "unavailable">("loading")
  const [user, setUser] = useState<AuthMe>()

  const checkAuth = useCallback(async () => {
    try {
      const auth = await api.getAuthMe()
      setUser(auth)
      setState(auth.mode === "none" || auth.authenticated ? "ready" : "login")
    } catch (err) {
      setState(err instanceof ApiError && err.status === 503 ? "unavailable" : "login")
    }
  }, [])

  // Nothing that one user has loaded may be shown to the next one.
  useEffect(() => {
    if (state === "login") queryClient.clear()
  }, [state])

  useEffect(() => {
    void Promise.resolve().then(checkAuth)
  }, [checkAuth])

  useEffect(() => {
    const handleAuthExpired = () => {
      setState("login")
      toast.info("Your session has expired. Please sign in again.", { id: "session" })
    }
    const handleAccessDenied = () => {
      toast.error("You do not have permission to access this resource.", { id: "access" })
    }
    const handleServiceUnavailable = () => {
      toast.error("The server is temporarily unavailable. Retrying may help.", { id: "server" })
    }
    window.addEventListener("trivy-ui:auth-expired", handleAuthExpired)
    window.addEventListener("trivy-ui:access-denied", handleAccessDenied)
    window.addEventListener("trivy-ui:service-unavailable", handleServiceUnavailable)
    return () => {
      window.removeEventListener("trivy-ui:auth-expired", handleAuthExpired)
      window.removeEventListener("trivy-ui:access-denied", handleAccessDenied)
      window.removeEventListener("trivy-ui:service-unavailable", handleServiceUnavailable)
    }
  }, [])

  const logout = () => {
    api.logout().finally(() => setState("login"))
  }

  if (state === "loading") {
    return (
      <>
        <div className="flex min-h-screen items-center justify-center text-muted-foreground">
          Loading...
        </div>
        <Toaster />
      </>
    )
  }
  if (state === "login") {
    return (
      <>
        <LoginPage methods={user?.methods ?? ["password"]} onLogin={checkAuth} />
        <Toaster />
      </>
    )
  }
  if (state === "unavailable") {
    return (
      <CustomErrorPage>
        <div className="flex min-h-screen items-center justify-center text-destructive">
          Authentication service is unavailable. Please try again later.
        </div>
        <Toaster />
      </CustomErrorPage>
    )
  }

  return (
    <ErrorBoundary>
      <Dashboard user={user} onLogout={logout} />
      <Toaster />
    </ErrorBoundary>
  )
}

export default App

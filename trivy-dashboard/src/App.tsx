import { useCallback, useEffect, useState } from "react"
import { Dashboard } from "./components/Dashboard"
import { ErrorBoundary } from "./components/ErrorBoundary"
import { LoginPage } from "./components/LoginPage"
import { api, ApiError, type AuthMe } from "./api/client"
import { toast } from "./lib/toast"
import { CustomErrorPage } from "./components/CustomErrorPage"
import { ToastHost } from "./components/ToastHost"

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

  useEffect(() => {
    void Promise.resolve().then(checkAuth)
  }, [checkAuth])

  useEffect(() => {
    const handleAuthExpired = () => {
      setState("login")
      toast("Your session has expired. Please sign in again.", "info")
    }
    const handleAccessDenied = () => {
      toast("You do not have permission to access this resource.", "error")
    }
    const handleServiceUnavailable = () => {
      toast("The server is temporarily unavailable. Retrying may help.", "error")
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
        <ToastHost />
      </>
    )
  }
  if (state === "login") {
    return (
      <>
        <LoginPage methods={user?.methods ?? ["password"]} onLogin={checkAuth} />
        <ToastHost />
      </>
    )
  }
  if (state === "unavailable") {
    return (
      <CustomErrorPage>
        <div className="flex min-h-screen items-center justify-center text-destructive">
          Authentication service is unavailable. Please try again later.
        </div>
        <ToastHost />
      </CustomErrorPage>
    )
  }

  return (
    <ErrorBoundary>
      <Dashboard user={user} onLogout={logout} />
      <ToastHost />
    </ErrorBoundary>
  )
}

export default App

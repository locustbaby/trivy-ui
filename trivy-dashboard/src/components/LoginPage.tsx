import { useState, useEffect } from "react"
import type { FormEvent } from "react"
import { Shield, Loader2, Eye, EyeOff } from "lucide-react"
import { api, ApiError } from "../api/client"
import { Alert, AlertDescription } from "./ui/alert"
import { Button } from "./ui/button"
import { Card, CardContent, CardHeader, CardTitle } from "./ui/card"
import { Checkbox } from "./ui/checkbox"
import { Input } from "./ui/input"
import { Label } from "./ui/label"
import { ConfigErrorPage, CustomErrorPageContent } from "./CustomErrorPage"
import { useCustomErrorPage } from "../lib/customErrorPage"

const SSO_ERRORS: Record<string, string> = {
  rejected: "Sign-in was not completed. Please try again.",
  no_access: "Your account has no access to any report. Ask an administrator to grant you a role.",
  unavailable: "The identity provider cannot be reached. Please try again later.",
}

function readSsoResult() {
  const params = new URLSearchParams(window.location.search)
  const code = params.get("auth_error")
  params.delete("auth_error")
  const query = params.toString()
  return {
    error: code ? (SSO_ERRORS[code] ?? SSO_ERRORS.rejected) : undefined,
    returnTo: window.location.pathname + (query ? `?${query}` : ""),
  }
}

interface LoginPageProps {
  methods: string[]
  onLogin: () => Promise<void>
}

const REMEMBER_USERNAME_KEY = "trivy-ui-remembered-username"

export function LoginPage({ methods, onLogin }: LoginPageProps) {
  const [username, setUsername] = useState("")
  const [password, setPassword] = useState("")
  const [showPassword, setShowPassword] = useState(false)
  const [rememberUsername, setRememberUsername] = useState(false)
  const [sso] = useState(readSsoResult)
  const [error, setError] = useState<string | undefined>(sso.error)
  const [errorStatus, setErrorStatus] = useState<number>()
  const [loading, setLoading] = useState(false)
  const customErrorPage = useCustomErrorPage()
  const acceptsPassword = methods.includes("password")

  useEffect(() => {
    const saved = localStorage.getItem(REMEMBER_USERNAME_KEY)
    if (saved) {
      setUsername(saved)
      setRememberUsername(true)
    }
  }, [])

  const submit = async (event: FormEvent) => {
    event.preventDefault()
    setError(undefined)
    setLoading(true)
    try {
      if (rememberUsername) {
        localStorage.setItem(REMEMBER_USERNAME_KEY, username.trim())
      } else {
        localStorage.removeItem(REMEMBER_USERNAME_KEY)
      }
      await api.login(username, password)
      await onLogin()
    } catch (err) {
      setError(
        err instanceof ApiError && err.status === 503
          ? "Authentication service is unavailable"
          : err instanceof Error
            ? err.message
            : "Login failed",
      )
      setErrorStatus(err instanceof ApiError ? err.status : undefined)
    } finally {
      setLoading(false)
    }
  }

  if (error && errorStatus === 503 && customErrorPage) {
    // Auth service is down and the operator provides a dedicated page
    // (contacts, runbooks): take over the whole screen instead of the form,
    // but keep a way back so recovery doesn't require a manual reload.
    return (
      <div className="relative">
        {customErrorPage.kind === "config" ? (
          <ConfigErrorPage
            title={customErrorPage.config.title}
            message={customErrorPage.config.message}
            items={customErrorPage.config.items ?? []}
          />
        ) : (
          <CustomErrorPageContent html={customErrorPage.html} />
        )}
        <div className="fixed bottom-6 left-1/2 z-10 -translate-x-1/2">
          <Button
            variant="outline"
            size="sm"
            onClick={() => {
              setError(undefined)
              setErrorStatus(undefined)
            }}
          >
            Back to sign in
          </Button>
        </div>
      </div>
    )
  }

  return (
    <main className="flex min-h-svh items-center justify-center bg-muted p-6">
      <Card className="w-full max-w-sm">
        <CardHeader className="items-center text-center">
          <Shield className="h-8 w-8 text-primary" />
          <CardTitle>
            <h1 className="text-xl">Trivy UI</h1>
          </CardTitle>
        </CardHeader>
        <CardContent>
          <form onSubmit={submit} className="grid gap-4" method="post" action="#">
            {acceptsPassword && (
              <>
                <div className="grid gap-2">
                  <Label htmlFor="username">Username</Label>
                  <Input
                    id="username"
                    name="username"
                    value={username}
                    onChange={(event) => setUsername(event.target.value)}
                    autoComplete="username"
                    required
                    autoCapitalize="none"
                    autoCorrect="off"
                    spellCheck="false"
                  />
                </div>
                <div className="grid gap-2">
                  <Label htmlFor="password">Password</Label>
                  <div className="relative">
                    <Input
                      id="password"
                      name="password"
                      type={showPassword ? "text" : "password"}
                      className="pr-9"
                      value={password}
                      onChange={(event) => setPassword(event.target.value)}
                      autoComplete="current-password"
                      required
                    />
                    <Button
                      type="button"
                      variant="ghost"
                      size="icon"
                      className="absolute right-0 top-0 text-muted-foreground"
                      onClick={() => setShowPassword(!showPassword)}
                      aria-label={showPassword ? "Hide password" : "Show password"}
                    >
                      {showPassword ? <EyeOff /> : <Eye />}
                    </Button>
                  </div>
                </div>
                <div className="flex items-center gap-2">
                  <Checkbox
                    id="remember"
                    checked={rememberUsername}
                    onCheckedChange={(checked) => setRememberUsername(checked === true)}
                  />
                  <Label htmlFor="remember" className="font-normal">
                    Remember username
                  </Label>
                </div>
              </>
            )}
            {error && (
              <Alert>
                <AlertDescription>{error}</AlertDescription>
              </Alert>
            )}
            {acceptsPassword && (
              <Button type="submit" disabled={loading}>
                {loading && <Loader2 className="animate-spin" />}
                Sign in
              </Button>
            )}
            {methods.includes("oidc") && (
              <Button
                type="button"
                variant={acceptsPassword ? "outline" : "default"}
                onClick={() => window.location.assign(api.oidcLoginUrl(sso.returnTo))}
              >
                Sign in with SSO
              </Button>
            )}
          </form>
        </CardContent>
      </Card>
    </main>
  )
}

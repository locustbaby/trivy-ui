import type { ReactNode } from "react"
import { Mail, ExternalLink, LifeBuoy } from "lucide-react"
import { useCustomErrorPage } from "../lib/customErrorPage"
import { Button } from "./ui/button"
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "./ui/card"

/**
 * Renders the operator-configured error page when one is set (structured
 * config preferred, raw HTML file as fallback), otherwise falls back to
 * children (the built-in error UI).
 */

export function ConfigErrorPage({
  title,
  message,
  items,
}: {
  title: string
  message: string
  items: { type: string; label: string; value: string }[]
}) {
  return (
    <main className="flex min-h-svh items-center justify-center bg-muted p-6">
      <Card className="w-full max-w-lg">
        <CardHeader>
          <CardTitle>
            <h1 className="flex items-center gap-2 text-xl">
              <LifeBuoy className="h-5 w-5 shrink-0 text-primary" />
              {title}
            </h1>
          </CardTitle>
          {message && <CardDescription>{message}</CardDescription>}
        </CardHeader>
        {items.length > 0 && (
          <CardContent className="grid gap-2">
            {items.map((item, index) => (
              <Button
                key={`${item.type}-${item.value}-${index}`}
                asChild
                variant="outline"
                className="justify-start"
              >
                <a
                  href={item.type === "email" ? `mailto:${item.value}` : item.value}
                  target={item.type === "link" ? "_blank" : undefined}
                  rel={item.type === "link" ? "noopener noreferrer" : undefined}
                >
                  {item.type === "email" ? <Mail /> : <ExternalLink />}
                  {item.label}
                  <span className="ml-auto truncate font-normal text-muted-foreground">
                    {item.value}
                  </span>
                </a>
              </Button>
            ))}
          </CardContent>
        )}
      </Card>
    </main>
  )
}

/** Presentational shell for a resolved raw-HTML custom page. */
export function CustomErrorPageContent({ html }: { html: string }) {
  return (
    <div className="flex min-h-screen items-start justify-center overflow-auto bg-background p-4 sm:items-center sm:p-8">
      <iframe
        className="h-[70vh] w-full max-w-2xl rounded-lg border bg-card"
        title="Custom error page"
        sandbox=""
        referrerPolicy="no-referrer"
        srcDoc={html}
        data-custom-error-page
      />
    </div>
  )
}

interface CustomErrorPageProps {
  children: ReactNode
}

/**
 * Renders the configured error page when one is set, otherwise falls back to
 * children. While resolution is still in flight the built-in fallback is
 * shown to avoid a blank flash.
 */
export function CustomErrorPage({ children }: CustomErrorPageProps) {
  const page = useCustomErrorPage()
  if (!page) return <>{children}</>
  if (page.kind === "config") {
    return (
      <ConfigErrorPage
        title={page.config.title}
        message={page.config.message}
        items={page.config.items ?? []}
      />
    )
  }
  return <CustomErrorPageContent html={page.html} />
}

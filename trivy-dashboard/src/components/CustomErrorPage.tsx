import type { ReactNode } from "react"
import { Mail, ExternalLink, LifeBuoy } from "lucide-react"
import { useCustomErrorPage } from "../lib/customErrorPage"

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
    <div className="flex min-h-screen items-center justify-center bg-background p-6">
      <div className="w-full max-w-lg rounded-2xl border bg-card p-8 shadow-xl">
        <div className="mb-4 flex items-center gap-3">
          <div className="rounded-xl bg-primary/10 p-2.5">
            <LifeBuoy className="h-6 w-6 text-primary" />
          </div>
          <h1 className="text-xl font-semibold">{title}</h1>
        </div>
        {message && <p className="mb-5 text-sm leading-relaxed text-muted-foreground">{message}</p>}
        {items.length > 0 && (
          <ul className="space-y-2.5">
            {items.map((item, index) => (
              <li key={`${item.type}-${item.value}-${index}`}>
                <a
                  href={item.type === "email" ? `mailto:${item.value}` : item.value}
                  target={item.type === "link" ? "_blank" : undefined}
                  rel={item.type === "link" ? "noopener noreferrer" : undefined}
                  className="flex items-center gap-2.5 rounded-xl border bg-background px-4 py-3 text-sm transition-colors hover:border-primary/30 hover:bg-muted/60"
                >
                  {item.type === "email" ? (
                    <Mail className="h-4 w-4 shrink-0 text-primary" />
                  ) : (
                    <ExternalLink className="h-4 w-4 shrink-0 text-primary" />
                  )}
                  <span className="font-medium">{item.label}</span>
                  <span className="ml-auto truncate text-muted-foreground">{item.value}</span>
                </a>
              </li>
            ))}
          </ul>
        )}
      </div>
    </div>
  )
}

/** Presentational shell for a resolved raw-HTML custom page. */
export function CustomErrorPageContent({ html }: { html: string }) {
  return (
    <div className="flex min-h-screen items-start justify-center overflow-auto bg-background p-4 sm:items-center sm:p-8">
      <iframe
        className="h-[70vh] w-full max-w-2xl rounded-2xl border bg-card shadow-xl"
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

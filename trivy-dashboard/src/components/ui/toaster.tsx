import type { CSSProperties } from "react"
import { Toaster as Sonner } from "sonner"

const THEME = {
  "--normal-bg": "hsl(var(--popover))",
  "--normal-text": "hsl(var(--popover-foreground))",
  "--normal-border": "hsl(var(--border))",
  "--border-radius": "var(--radius)",
  // An open dialog turns off pointer events for the rest of the page.
  pointerEvents: "auto",
} as CSSProperties

export function Toaster() {
  return <Sonner position="bottom-right" duration={6000} closeButton style={THEME} />
}

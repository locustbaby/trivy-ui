export const THEME_COLORS = ["blue", "violet", "green", "slate"] as const
export type ThemeColor = (typeof THEME_COLORS)[number]

const STORAGE_KEY = "theme-color"

export function readThemeColor(): ThemeColor {
  const stored = localStorage.getItem(STORAGE_KEY)
  return THEME_COLORS.find((color) => color === stored) ?? THEME_COLORS[0]
}

/** The colours themselves are in index.css. */
export function applyThemeColor(color: ThemeColor) {
  document.documentElement.dataset.color = color
}

export function saveThemeColor(color: ThemeColor) {
  localStorage.setItem(STORAGE_KEY, color)
  applyThemeColor(color)
}

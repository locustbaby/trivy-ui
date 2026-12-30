import { useState } from "react"
import { Moon, Sun } from "lucide-react"
import { useTheme } from "next-themes"
import { readThemeColor, saveThemeColor, THEME_COLORS, type ThemeColor } from "../lib/themeColor"
import { Button } from "./ui/button"
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuRadioGroup,
  DropdownMenuRadioItem,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from "./ui/dropdown-menu"

const MODES = ["light", "dark", "system"]

export function ThemeMenu() {
  const { theme, setTheme } = useTheme()
  const [color, setColor] = useState(readThemeColor)
  return (
    <DropdownMenu modal={false}>
      <DropdownMenuTrigger asChild>
        <Button variant="ghost" size="icon" aria-label="Theme" title="Theme">
          <Sun className="dark:hidden" />
          <Moon className="hidden dark:block" />
        </Button>
      </DropdownMenuTrigger>
      <DropdownMenuContent align="end">
        <DropdownMenuRadioGroup aria-label="Mode" value={theme} onValueChange={setTheme}>
          {MODES.map((mode) => (
            <DropdownMenuRadioItem key={mode} value={mode} className="capitalize">
              {mode}
            </DropdownMenuRadioItem>
          ))}
        </DropdownMenuRadioGroup>
        <DropdownMenuSeparator />
        <DropdownMenuRadioGroup
          aria-label="Colour"
          value={color}
          onValueChange={(value) => {
            setColor(value as ThemeColor)
            saveThemeColor(value as ThemeColor)
          }}
        >
          {THEME_COLORS.map((name) => (
            <DropdownMenuRadioItem key={name} value={name} className="capitalize">
              {name}
              <span data-color={name} className="ml-auto h-4 w-4 rounded-full bg-primary" />
            </DropdownMenuRadioItem>
          ))}
        </DropdownMenuRadioGroup>
      </DropdownMenuContent>
    </DropdownMenu>
  )
}

import js from "@eslint/js"
import globals from "globals"
import reactHooks from "eslint-plugin-react-hooks"
import reactRefresh from "eslint-plugin-react-refresh"
import tseslint from "typescript-eslint"
import jsxA11y from "eslint-plugin-jsx-a11y"
import pluginQuery from "@tanstack/eslint-plugin-query"
import { defineConfig, globalIgnores } from "eslint/config"

export default defineConfig([
  globalIgnores(["dist"]),
  {
    files: ["**/*.{ts,tsx}"],
    extends: [
      js.configs.recommended,
      tseslint.configs.recommended,
      reactHooks.configs.flat.recommended,
      reactRefresh.configs.vite,
      pluginQuery.configs["flat/recommended"],
      jsxA11y.flatConfigs.recommended,
    ],
    languageOptions: {
      ecmaVersion: 2020,
      globals: globals.browser,
    },
  },
  {
    files: ["src/**/*.tsx"],
    ignores: ["src/components/ui/**"],
    rules: {
      "no-restricted-syntax": [
        "error",
        {
          selector:
            "JSXOpeningElement[name.name=/^(button|input|select|textarea|table|label|dialog|progress)$/]",
          message: "Use the shadcn/ui component from src/components/ui.",
        },
        {
          selector:
            ":matches(Literal[value=/(^|[ :])(bg|text|border|ring|fill|stroke|from|to|via)-(red|orange|amber|yellow|lime|green|emerald|teal|cyan|sky|blue|indigo|violet|purple|fuchsia|pink|rose|slate|gray|zinc|neutral|stone)-[0-9]/], TemplateElement[value.raw=/(^|[ :])(bg|text|border|ring|fill|stroke|from|to|via)-(red|orange|amber|yellow|lime|green|emerald|teal|cyan|sky|blue|indigo|violet|purple|fuchsia|pink|rose|slate|gray|zinc|neutral|stone)-[0-9]/])",
          message: "Use a colour of the theme (src/index.css).",
        },
        {
          selector: "Literal[value=/(^|[ :])(text|rounded|p[xytrbl]?|m[xytrbl]?|gap)-\\[/]",
          message: "Use a step of the Tailwind scale.",
        },
      ],
    },
  },
  {
    // Kept as the shadcn CLI writes them.
    files: ["src/components/ui/**"],
    rules: {
      "react-refresh/only-export-components": "off",
      "react-hooks/purity": "off",
      "jsx-a11y/heading-has-content": "off",
    },
  },
])

import { useEffect, useState } from "react"
import type { useView } from "./useView"

const SEARCH_DELAY = 300

/** The text of a search field, which reaches the URL once typing pauses. */
export function useSearchText(applied: string, onUpdate: ReturnType<typeof useView>["update"]) {
  const [typed, setTyped] = useState({ search: applied, from: applied })
  // Text from the URL wins after navigation, such as the back button.
  const search = typed.from === applied ? typed.search : applied

  useEffect(() => {
    if (search === applied) return
    const timer = window.setTimeout(() => onUpdate({ search }, { replace: true }), SEARCH_DELAY)
    return () => window.clearTimeout(timer)
  }, [search, applied, onUpdate])

  return [search, (value: string) => setTyped({ search: value, from: applied })] as const
}

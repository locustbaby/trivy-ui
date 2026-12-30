import { useCallback, useEffect, useRef, useState } from "react"
import { errorMessage, isAbort } from "./utils"

const REFRESH_INTERVAL = 15_000

interface PollState<T> {
  key: string
  data?: T
  error?: string
}

/**
 * Loads data and refreshes it while the page is visible. Data of another key is
 * never returned. A failed refresh keeps the last data next to the error.
 */
export function usePolling<T>(key: string, load: (signal: AbortSignal) => Promise<T>) {
  const [state, setState] = useState<PollState<T>>({ key })
  const loadRef = useRef(load)
  const refreshRef = useRef<() => void>(() => {})

  useEffect(() => {
    loadRef.current = load
  }, [load])

  useEffect(() => {
    let controller: AbortController | undefined
    const run = async () => {
      controller?.abort()
      const current = new AbortController()
      controller = current
      try {
        const data = await loadRef.current(current.signal)
        if (!current.signal.aborted) setState({ key, data })
      } catch (error) {
        if (current.signal.aborted || isAbort(error)) return
        setState((previous) => ({
          key,
          data: previous.key === key ? previous.data : undefined,
          error: errorMessage(error),
        }))
      }
    }
    const refreshIfVisible = () => {
      if (document.visibilityState === "visible") void run()
    }
    refreshRef.current = () => void run()

    void run()
    const timer = window.setInterval(refreshIfVisible, REFRESH_INTERVAL)
    document.addEventListener("visibilitychange", refreshIfVisible)
    return () => {
      controller?.abort()
      window.clearInterval(timer)
      document.removeEventListener("visibilitychange", refreshIfVisible)
    }
  }, [key])

  const refresh = useCallback(() => refreshRef.current(), [])
  const current: PollState<T> = state.key === key ? state : { key }
  return { data: current.data, error: current.error, refresh }
}

import { useEffect, useRef } from "react"
import { Loader2 } from "lucide-react"

interface LoadMoreProps {
  /** Absent while the next rows cannot be loaded, for example because they are on their way. */
  onVisible?: () => void
}

/** The end of a list that grows while it is scrolled. */
export function LoadMore({ onVisible }: LoadMoreProps) {
  const ref = useRef<HTMLDivElement>(null)
  useEffect(() => {
    if (!onVisible || !ref.current) return
    const observer = new IntersectionObserver((entries) => {
      if (entries[0].isIntersecting) onVisible()
    })
    observer.observe(ref.current)
    return () => observer.disconnect()
  }, [onVisible])
  return (
    <div ref={ref} className="flex justify-center py-6">
      <Loader2 className="h-5 w-5 animate-spin text-muted-foreground" />
    </div>
  )
}

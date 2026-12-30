import { Search } from "lucide-react"
import { cn } from "@/lib/utils"
import { Input } from "./ui/input"

interface SearchInputProps {
  label: string
  value: string
  onChange: (value: string) => void
  className?: string
}

export function SearchInput({ label, value, onChange, className }: SearchInputProps) {
  return (
    <div className={cn("relative", className)}>
      <Search className="pointer-events-none absolute left-2.5 top-2.5 h-4 w-4 text-muted-foreground" />
      <Input
        type="search"
        aria-label={label}
        placeholder="Search"
        className="pl-8"
        value={value}
        onChange={(event) => onChange(event.target.value)}
      />
    </div>
  )
}

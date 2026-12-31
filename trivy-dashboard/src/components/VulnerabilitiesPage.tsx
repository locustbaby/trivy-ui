import type { Grouping } from "../api/client"
import { GROUPINGS, type useView, type View } from "../lib/useView"
import { ListSwitch } from "./ListSwitch"
import { VulnerableList } from "./VulnerableList"

interface VulnerabilitiesPageProps {
  view: View
  grouping: Grouping
  onUpdate: ReturnType<typeof useView>["update"]
}

export function VulnerabilitiesPage({ view, grouping, onUpdate }: VulnerabilitiesPageProps) {
  return (
    <>
      <ListSwitch
        options={GROUPINGS}
        value={grouping}
        onChange={(next) => onUpdate({ grouping: next })}
      />
      <VulnerableList view={view} grouping={grouping} onUpdate={onUpdate} />
    </>
  )
}

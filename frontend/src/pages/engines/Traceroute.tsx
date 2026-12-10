import EnginePage from './EnginePage'
import TracerouteResults from './TracerouteResults'
import TracerouteRunFilters from './TracerouteRunFilters'
import TracerouteRunForm from './TracerouteRunForm'
import { tracerouteConfig } from './engineConfigs'

export default function Traceroute() {
  return (
    <EnginePage
      config={{
        ...tracerouteConfig,
        runFormComponent: TracerouteRunForm,
        resultsComponent: TracerouteResults,
        runFiltersComponent: TracerouteRunFilters,
        collapsibleCards: true,
      }}
    />
  )
}

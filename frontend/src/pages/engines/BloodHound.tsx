import EnginePage from './EnginePage'
import BloodHoundResults from './BloodHoundResults'
import BloodHoundRunForm from './BloodHoundRunForm'
import { bloodhoundConfig } from './engineConfigs'

export default function BloodHound() {
  return (
    <EnginePage
      config={{
        ...bloodhoundConfig,
        runFormComponent: BloodHoundRunForm,
        resultsComponent: BloodHoundResults,
      }}
    />
  )
}

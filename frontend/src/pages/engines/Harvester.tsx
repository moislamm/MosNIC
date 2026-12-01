import EnginePage from './EnginePage'
import { harvesterConfig } from './engineConfigs'

export default function Harvester() {
  return <EnginePage config={harvesterConfig} />
}

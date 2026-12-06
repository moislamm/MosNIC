import EnginePage from './EnginePage'
import { wmiConfig } from './engineConfigs'

export default function Wmi() {
  return <EnginePage config={wmiConfig} />
}

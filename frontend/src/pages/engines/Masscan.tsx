import EnginePage from './EnginePage'
import { masscanConfig } from './engineConfigs'

export default function Masscan() {
  return <EnginePage config={masscanConfig} />
}

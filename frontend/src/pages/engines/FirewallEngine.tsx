import EnginePage from './EnginePage'
import { firewallConfig } from './engineConfigs'

export default function FirewallEngine() {
  return <EnginePage config={firewallConfig} />
}

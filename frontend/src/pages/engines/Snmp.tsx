import EnginePage from './EnginePage'
import { snmpConfig } from './engineConfigs'

export default function Snmp() {
  return <EnginePage config={snmpConfig} />
}

import EnginePage from './EnginePage'
import { sshConfig } from './engineConfigs'

export default function Ssh() {
  return <EnginePage config={sshConfig} />
}

import EnginePage from './EnginePage'
import NetExecRunForm from './NetExecRunForm'
import { netexecConfig } from './engineConfigs'

export default function NetExec() {
  return <EnginePage config={{ ...netexecConfig, runFormComponent: NetExecRunForm }} />
}

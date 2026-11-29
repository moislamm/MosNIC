import { useEffect, useRef, useState } from 'react'
import { getToken, wsUrl } from '../api/client'

export interface ScanWsMessage {
  scan_id?: string | number
  status: string
  stage?: string | null
  /** Plain-language progress note from the runner, when it sends one. */
  progress_note?: string | null
  hosts_discovered?: number
  ports_found?: number
  elapsed_seconds?: number
  /** Backend sends this as a JSON array of lines; older payloads may send a string. */
  live_output?: unknown
  error?: string
}

/**
 * Normalise the backend's live_output into plain text lines, whatever shape
 * it arrives in: a string, an array of strings, or an array of objects.
 * Never returns raw JSON — every line is displayable text.
 */
/**
 * Display-only scrub of the engine's raw console lines: the scanner
 * binary prints its own name ("Nmap ...", "Nmap scan report for ...",
 * "Nmap done: ...") into its stdout, and the GUI must not show it.
 * Only the displayed text is changed here — the stored raw output
 * and the XML file on disk stay verbatim.
 */
function scrubEngineName(line: string): string {
  return line
    .replace(/\s*\(\s*https?:\/\/nmap\.org\s*\)/gi, '')
    .replace(/\bnmap\b/gi, 'Scanner')
}

export function liveOutputLines(value: unknown): string[] {
  if (value === null || value === undefined) return []
  if (Array.isArray(value)) {
    const out: string[] = []
    for (const item of value) {
      if (typeof item === 'string') out.push(...item.split('\n').map(scrubEngineName))
      else if (item !== null && item !== undefined) out.push(...String(item).split('\n').map(scrubEngineName))
    }
    return out
  }
  if (typeof value === 'string') return value.split('\n').map(scrubEngineName)
  return [scrubEngineName(String(value))]
}

/**
 * Live scan feed over /ws/scans/{id}. The backend pushes a JSON message
 * roughly every second with status/stage/counters/elapsed and any NEW
 * live_output lines since the previous message (the first message carries
 * the full output so far).
 *
 * Returns { connected, failed }: `failed` is true when the socket errored
 * or the server reported an error — callers should fall back to polling
 * and say so in the UI.
 */
export function useScanWebSocket(
  scanId: string | number | undefined,
  enabled: boolean,
  onMessage: (msg: ScanWsMessage) => void,
): { connected: boolean; failed: boolean } {
  const [connected, setConnected] = useState(false)
  const [failed, setFailed] = useState(false)
  const onMessageRef = useRef(onMessage)
  onMessageRef.current = onMessage

  useEffect(() => {
    if (!scanId || !enabled) return
    let cancelled = false
    const token = getToken()
    const ws = new WebSocket(wsUrl(`/ws/scans/${scanId}${token ? `?token=${encodeURIComponent(token)}` : ''}`))
    ws.onopen = () => {
      if (!cancelled) {
        setConnected(true)
        setFailed(false)
      }
    }
    ws.onmessage = (ev) => {
      if (cancelled) return
      try {
        const data = JSON.parse(ev.data) as ScanWsMessage
        if (data && typeof data === 'object') {
          if (data.error) {
            setFailed(true)
            setConnected(false)
            return
          }
          onMessageRef.current(data)
        }
      } catch {
        // Non-JSON frame: treat it as a single output line.
        onMessageRef.current({ status: '', live_output: [ev.data] })
      }
    }
    ws.onerror = () => {
      if (!cancelled) {
        setFailed(true)
        setConnected(false)
      }
    }
    ws.onclose = () => {
      if (!cancelled) setConnected(false)
    }
    return () => {
      cancelled = true
      ws.close()
    }
  }, [scanId, enabled])

  return { connected, failed }
}

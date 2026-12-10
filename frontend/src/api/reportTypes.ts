/** The report types the backend report engine accepts
 *  (backend/app/services/reports.py REPORT_TYPES). ONE source of
 *  truth — Reports.tsx (on-demand) and ScheduledReports.tsx
 *  (scheduled) both import it (1.30.0 audit G2/G6/G16). The two
 *  pages used to carry their own copies and they drifted: the
 *  scheduled list was missing 14 types and mislabelled 'ports' as
 *  'Port changes'.
 *
 *  Two backend entries are aliases, not types, and are NOT listed:
 *  'scan_summary' normalises to 'scan' and 'port_changes' to
 *  'port-changes' (reports.py normalise_report_type). The parity
 *  test tests/test_report_types_parity_1_30_0.py asserts this list
 *  equals the backend set minus those two aliases.
 */
export type ReportType = 'inventory' | 'scan' | 'vulnerability' | 'executive' | 'ports' | 'port-changes'
  | 'arp-inventory' | 'arp-changes' | 'arp-conflicts' | 'arp-sources' | 'syslog'
  | 'topology' | 'device-detail' | 'change' | 'correlation'
  | 'firewall-rules' | 'firewall-nat' | 'firewall-security' | 'patch' | 'config_drift' | 'traffic' | 'master'

export const REPORT_TYPES: { value: ReportType; label: string; desc: string }[] = [
  { value: 'inventory', label: 'Inventory', desc: 'Every device on the network, with its open ports and services.' },
  { value: 'scan', label: 'Scan results', desc: 'Everything one scan found — hosts, ports, services and findings.' },
  { value: 'vulnerability', label: 'Vulnerability report', desc: 'Security findings from vulnerability scans, worst first.' },
  // 1.28.0 patch tracking: counts by state, per-device rows with the
  // top CVE and fixed-in version, and a not-covered / unknown section.
  // Executive tier is counts and sentences only (zero IPs, versions,
  // CVE ids) — the same rule as the other executive reports.
  { value: 'patch', label: 'Patch tracking', desc: 'Which devices are behind on updates, with the CVE that makes it urgent — worst first, with the fixed version where NVD states one.' },
  // 1.29.0 Config drift (brief §11): summary, per-finding rows.
  // Executive tier drops the detail section in _resolve_sections
  // (counts + sentences only — zero IPs, zero config text).
  { value: 'config_drift', label: 'Config drift', desc: 'What changed on device configs since the last known-good snapshot — device, finding, severity, and what the config said.' },
  { value: 'executive', label: 'Executive summary', desc: 'The big picture for leadership — what matters, and what needs doing.' },
  { value: 'ports', label: 'Ports', desc: 'Every open port, by service and by number.' },
  { value: 'port-changes', label: 'Port changes', desc: 'Which ports opened or closed over a date range, and on which devices.' },
  { value: 'arp-inventory', label: 'ARP inventory', desc: 'What hosts and MACs the ARP sync knows about right now, with vendors and coverage.' },
  { value: 'arp-changes', label: 'ARP changes', desc: 'What changed in the ARP data over a date range — new hosts, MAC changes, entries gone stale.' },
  { value: 'arp-conflicts', label: 'ARP conflicts', desc: 'MAC disagreements waiting for your decision, plus what was already decided.' },
  { value: 'arp-sources', label: 'ARP sources', desc: 'Is the ARP sync itself healthy, and does it cover the network?' },
  { value: 'syslog', label: 'Syslog ingest', desc: 'Log messages collected from your devices — top talkers, blocked addresses and alerts over a date range.' },
  // 1.27.0 Deep Discovery report types (brief §7, coordinator-owned backend).
  { value: 'topology', label: 'Topology', desc: 'L2/L3/combined graph summary — node/edge counts, confirmed vs inferred vs observed edges, VLANs, subnets, neighbours.' },
  { value: 'device-detail', label: 'Device detail', desc: 'One device, everything MosNIC knows — fields + sources, interfaces, VLANs, routes, neighbours, WMI inventory, findings, changes.' },
  { value: 'change', label: 'Change report', desc: 'What changed over a date range — what, when, on what, old → new.' },
  { value: 'correlation', label: 'Correlation', desc: 'Correlation + conflicts over a date range — devices merged, provenance coverage, open/resolved conflicts by type.' },
  // 1.30.5 NetFlow traffic analysis (brief §5.3/§7): rollups only —
  // top talkers, apps, domains, unidentified devices, IOC matches.
  { value: 'traffic', label: 'Traffic', desc: 'NetFlow / sFlow / IPFIX traffic over a date range — top talkers, applications, domains, unidentified devices and known-bad addresses seen in traffic.' },
  // 1.30.11 Master Scan: the combined report for one master run.
  { value: 'master', label: 'Master Scan', desc: 'One master scan end to end — what each stage found, the funnel from targets to findings, and what to do next.' },
  { value: 'firewall-rules', label: 'Firewall rules', desc: 'All firewall rules in order, with hit counts and the permissive/shadowed/unused flags.' },
  { value: 'firewall-nat', label: 'Firewall NAT', desc: 'NAT rules with their matching firewall rule — or the “no matching rule” flag.' },
  { value: 'firewall-security', label: 'Firewall security summary', desc: 'Executive summary — how many any-any rules, management exposed to WAN, VPNs down. No rule contents in the Executive tier by design.' },
]

export const TYPE_LABELS: Record<string, string> = Object.fromEntries(REPORT_TYPES.map((t) => [t.value, t.label]))

/** Short label for a type value, falling back to the raw value for
 *  legacy rows stored under an alias (e.g. 'scan_summary' before
 *  the backend normaliser existed). */
export function reportTypeLabel(value?: string | null): string {
  if (!value) return ''
  return TYPE_LABELS[value] ?? value
}

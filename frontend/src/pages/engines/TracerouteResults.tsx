/**
 * Traceroute results: live visual geo map (shared Topology world
 * map primitives, DB-IP Lite), hop-card path, synchronised detail
 * table, selected-hop details with WHOIS-on-selection, hop filters,
 * plain-language interpretation and compare. Cards collapse/expand
 * (persisted), follow the page search and collapse/expand-all.
 * Silent/private/CGNAT/no-geo hops are shown with reasons and never
 * plotted or invented.
 */
import { useEffect, useMemo, useRef, useState, type ReactNode } from 'react'
import { compareTracerouteRuns, getErrorMessage } from '../../api/client'
import type { EngineResult, EngineRun } from '../../api/types'
import { IntelButton, isPublicIp } from '../../components/IntelLookup'
import { useCollapsedCards } from '../../components/collapsibleCards'
import { Badge, Button, Card, CollapseToggle, ErrorBox, formatDateTime } from '../../components/ui'
import TracerouteGeoMap, { hopKey } from './TracerouteGeoMap'
import {
  compareDiffLines, formatMs, formatPct, groupHopsByTtl, hopsFromResults,
  interpretationNotes, probePreset, runOptions, runSummary, type Hop,
} from './traceroute'
import {
  EMPTY_HOP_FILTERS, buildSegments, classifyHop, filterHops,
  hopFiltersActive, type HopFilters,
} from './tracerouteGeo'

export interface TracerouteResultsProps {
  results: EngineResult[]
  run?: EngineRun | null
  runs?: EngineRun[]
  cardSearch?: string
  collapseSignal?: { value: boolean; n: number } | null
}
type CardId = 'summary' | 'hopFilters' | 'map' | 'path' | 'hopDetails' | 'table' | 'interpretation' | 'compare'
const CARD_DEFAULTS: Record<CardId, boolean> = {
  summary: false, hopFilters: true, map: false, path: false,
  hopDetails: false, table: false, interpretation: false, compare: true,
}
const CARD_SEARCH: Record<CardId, string> = {
  summary: 'summary destination reached protocol source hops provider asn path',
  hopFilters: 'hop filters isp asn country city ip subnet keyword loss latency silent private public destination',
  map: 'map geo world path plotted hops asn boundary fit labels replay live',
  path: 'path hops cards source destination silent private ecmp',
  hopDetails: 'hop details whois isp asn organisation city country latency jitter loss sent received reply',
  table: 'table hops responder provider place sent received loss last avg best worst jitter',
  interpretation: 'interpretation what this path shows notes loss silent provider',
  compare: 'compare earlier run differences changes',
}
function geoText(h: Hop): string {
  return [h.city, h.region, h.countryName ?? h.countryCode].filter(Boolean).join(', ')
}
function asnText(h: Hop): string {
  if (!h.asn && !h.asnOrg) return ''
  return [h.asn ? `AS${h.asn}` : '', h.asnOrg ?? ''].filter(Boolean).join(' · ')
}
const inputCls =
  'w-full min-w-0 rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm dark:border-slate-600 dark:bg-slate-800'

export default function TracerouteResults({
  results, run, runs = [], cardSearch = '', collapseSignal = null,
}: TracerouteResultsProps) {
  const hops = useMemo(() => hopsFromResults(results), [results])
  const groups = useMemo(() => groupHopsByTtl(hops), [hops])
  const options = runOptions(run)
  const summary = runSummary(run)
  const notes = useMemo(() => interpretationNotes(run, hops), [run, hops])
  const [selected, setSelected] = useState<string | null>(null)
  const [compareId, setCompareId] = useState('')
  const [compareLines, setCompareLines] = useState<string[] | null>(null)
  const [compareError, setCompareError] = useState('')
  const [compareBusy, setCompareBusy] = useState(false)
  const [hopFilters, setHopFilters] = useState<HopFilters>(EMPTY_HOP_FILTERS)
  const [labels, setLabels] = useState(true)
  const [fitKey, setFitKey] = useState(0)
  const [replayTtl, setReplayTtl] = useState<number | null>(null)
  const replayTimer = useRef<number | null>(null)
  const { isCollapsed, setCardCollapsed, setAllCollapsed } =
    useCollapsedCards('mosnic.tracerouteCollapsed', CARD_DEFAULTS)
  const runId = run ? String(run.id) : ''
  useEffect(() => {
    setSelected(null); setCompareId(''); setCompareLines(null)
    setCompareError(''); setReplayTtl(null)
  }, [runId])
  useEffect(() => {
    if (collapseSignal) setAllCollapsed(collapseSignal.value)
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [collapseSignal?.n])
  useEffect(() => () => {
    if (replayTimer.current) window.clearInterval(replayTimer.current)
  }, [])
  const shownHops = useMemo(() => filterHops(hops, hopFilters), [hops, hopFilters])
  const filtersActive = hopFiltersActive(hopFilters)
  const segments = useMemo(() => buildSegments(shownHops, hops), [shownHops, hops])
  const selectedHop = hops.find((h) => hopKey(h) === selected) ?? null
  if (hops.length === 0) return null
  const destinationInput =
    (typeof options.destination_input === 'string' && options.destination_input) || run?.target || ''
  const destinationIp = typeof options.destination_ip === 'string' ? options.destination_ip : null
  const probeType = typeof options.probe_type === 'string' ? options.probe_type : ''
  const port = typeof options.destination_port === 'number' ? options.destination_port : null
  const transport = typeof options.transport === 'string' ? options.transport : null
  const sourceLabel =
    (typeof options.source_label === 'string' && options.source_label) || 'This MosNIC server'
  const status = String(run?.status ?? '')
  const live = status === 'pending' || status === 'running'
  const reached = summary.reached ?? hops.some((h) => h.isDestination)
  const maxAvg = Math.max(...hops.map((h) => h.avgMs ?? 0), 0)
  const hasGeo = hops.some((h) => h.city || h.countryName || h.countryCode || h.asn)
  const attribution = summary.geoAttribution || 'IP Geolocation by DB-IP'
  const otherRuns = runs.filter((r) => String(r.id) !== runId)
  const notPlotted = shownHops.filter((h) => !classifyHop(h).plotted)
  const maxTtl = Math.max(...hops.map((h) => h.ttl), 0)
  const query = cardSearch.trim().toLowerCase()
  const cardMatches = (id: CardId) =>
    !query || query.split(/\s+/).every((w) => CARD_SEARCH[id].includes(w))
  function renderCard(id: CardId, title: string, sub: string, body: ReactNode) {
    const collapsed = query ? false : isCollapsed(id)
    return (
      <Card className={`p-0 ${query && cardMatches(id) ? 'ring-2 ring-teal-500' : ''} ${cardMatches(id) ? '' : 'hidden'}`}>
        <div className="flex flex-wrap items-start justify-between gap-3 border-b border-slate-200 px-5 py-4 dark:border-slate-800">
          <div className="flex items-start gap-2">
            <CollapseToggle collapsed={collapsed} label={title}
              onToggle={() => setCardCollapsed(id, !isCollapsed(id))} />
            <div>
              <h4 className="text-base font-semibold">{title}</h4>
              {sub && <p className="mt-0.5 text-sm text-slate-500 dark:text-slate-400">{sub}</p>}
            </div>
          </div>
        </div>
        <div className={collapsed ? 'hidden' : 'px-5 py-4'}>{body}</div>
      </Card>
    )
  }
  async function compare() {
    if (!runId || !compareId) return
    setCompareBusy(true); setCompareError(''); setCompareLines(null)
    try {
      const diff = await compareTracerouteRuns(runId, compareId)
      setCompareLines(compareDiffLines(diff))
    } catch (err) {
      setCompareError(getErrorMessage(err))
    } finally { setCompareBusy(false) }
  }
  function replay() {
    const reduced = window.matchMedia?.('(prefers-reduced-motion: reduce)').matches
    if (replayTimer.current) { window.clearInterval(replayTimer.current); replayTimer.current = null }
    if (reduced) {
      setReplayTtl((cur) => (cur === null || cur >= maxTtl ? 1 : cur + 1))
      return
    }
    let ttl = 1
    setReplayTtl(ttl)
    replayTimer.current = window.setInterval(() => {
      ttl += 1
      if (ttl > maxTtl) {
        if (replayTimer.current) window.clearInterval(replayTimer.current)
        replayTimer.current = null; setReplayTtl(null)
      } else setReplayTtl(ttl)
    }, 700)
  }
  const setFilter = (patch: Partial<HopFilters>) =>
    setHopFilters((prev) => ({ ...prev, ...patch }))
  return (
    <div className="mb-4 min-w-0 space-y-4">
      {renderCard('summary', 'Path summary',
        live ? 'Live — hops plot as they are discovered' : status === 'cancelled' ? 'Cancelled — partial path' : '',
        <>
          <div className="flex flex-wrap items-center gap-2">
            <span className="min-w-0 break-all text-sm font-medium">
              {destinationInput}
              {destinationIp && destinationIp !== destinationInput && (
                <span className="text-slate-500 dark:text-slate-400"> ({destinationIp})</span>
              )}
            </span>
            {live ? <Badge color="blue">Running — live path</Badge>
              : reached ? <Badge color="green">Reached</Badge>
              : <Badge color="amber">Not reached</Badge>}
            {probeType && (
              <Badge color="slate">
                {probePreset(probeType).label}
                {port !== null && !probePreset(probeType).label.includes(String(port)) ? ` · port ${port}` : ''}
                {transport && probeType === 'dns' ? ` · ${transport.toUpperCase()}` : ''}
              </Badge>
            )}
          </div>
          <dl className="mt-2 grid grid-cols-2 gap-x-4 gap-y-1 text-xs text-slate-600 dark:text-slate-300 sm:grid-cols-3 lg:grid-cols-6">
            <div className="min-w-0"><dt className="text-slate-500 dark:text-slate-400">Source</dt><dd className="break-words font-medium">{sourceLabel}</dd></div>
            <div><dt className="text-slate-500 dark:text-slate-400">Hops</dt><dd className="font-medium">{summary.hopCount ?? groups.length}</dd></div>
            <div><dt className="text-slate-500 dark:text-slate-400">Final average</dt><dd className="font-medium">{formatMs(summary.finalAvgMs)}</dd></div>
            <div><dt className="text-slate-500 dark:text-slate-400">Final probe-reply loss</dt><dd className="font-medium">{formatPct(summary.finalLossPct)}</dd></div>
            <div><dt className="text-slate-500 dark:text-slate-400">Silent hops</dt><dd className="font-medium">{summary.silentHops.length > 0 ? summary.silentHops.join(', ') : groups.filter((g) => g.hops.every((h) => !h.responderIp)).length}</dd></div>
            <div className="min-w-0"><dt className="text-slate-500 dark:text-slate-400">Provider path</dt><dd className="break-words font-medium">{summary.asnPath.length > 0 ? summary.asnPath.map((a) => `AS${String(a).replace(/^AS/i, '')}`).join(' → ') : '—'}</dd></div>
          </dl>
          {live && (
            <p className="mt-2 text-sm text-slate-600 dark:text-slate-300">
              Probing… {hops.length} hop{hops.length === 1 ? '' : 's'} discovered so far
              {hops.length > 0 ? `, latest hop ${maxTtl}` : ''}. The map updates as results arrive.
            </p>
          )}
          {(status === 'cancelled' || status === 'failed') && (
            <p className="mt-2 text-sm text-amber-700 dark:text-amber-300">
              {status === 'cancelled' ? 'Cancelled — partial path shown.' : 'Failed — hops discovered before the failure are shown.'}
            </p>
          )}
        </>)}

      {renderCard('hopFilters', 'Hop filters',
        filtersActive
          ? `Showing ${shownHops.length} of ${hops.length} hops (${hops.length - shownHops.length} filtered out — dashed connectors mark the gaps)`
          : 'Filter the map, path and table by provider, place, address or measurements',
        <>
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-4">
            {([
              ['keyword', 'Keyword', 'router, place, AS…'],
              ['asn', 'AS number', '64500'],
              ['isp', 'ISP / network organisation', 'Example Transit'],
              ['country', 'Country', 'GB or United Kingdom'],
              ['city', 'City', 'London'],
              ['ip', 'IP or subnet', '203.0.113.0/24'],
              ['minLoss', 'Minimum loss %', '0'],
              ['maxLoss', 'Maximum loss %', '100'],
              ['minLatency', 'Minimum avg latency ms', '0'],
              ['maxLatency', 'Maximum avg latency ms', '100'],
            ] as [keyof HopFilters, string, string][]).map(([name, label, placeholder]) => (
              <div key={name} className="min-w-0">
                <label htmlFor={`hop-filter-${name}`} className="mb-1 block text-sm font-medium">{label}</label>
                <input id={`hop-filter-${name}`} value={String(hopFilters[name])} placeholder={placeholder}
                  onChange={(e) => setFilter({ [name]: e.target.value } as Partial<HopFilters>)}
                  className={inputCls} />
              </div>
            ))}
            <div className="min-w-0">
              <label htmlFor="hop-filter-scope" className="mb-1 block text-sm font-medium">Hop type</label>
              <select id="hop-filter-scope" value={hopFilters.scope}
                onChange={(e) => setFilter({ scope: e.target.value })} className={inputCls}>
                <option value="">Any hop type</option>
                <option value="silent">Silent / no reply</option>
                <option value="private">Private / local</option>
                <option value="cgnat">CGNAT</option>
                <option value="public">Public</option>
                <option value="no-geo">Public, no geo</option>
                <option value="country-only">Country-only placement</option>
                <option value="destination">Destination</option>
              </select>
            </div>
            <label className="flex items-end gap-2 pb-2 text-sm">
              <input type="checkbox" checked={hopFilters.destinationOnly}
                onChange={(e) => setFilter({ destinationOnly: e.target.checked })} />
              Destination only
            </label>
          </div>
          <div className="mt-3 flex flex-wrap items-center gap-2">
            <Button type="button" variant="secondary" disabled={!filtersActive}
              onClick={() => setHopFilters(EMPTY_HOP_FILTERS)}>Clear hop filters</Button>
            <span className="text-xs text-slate-500 dark:text-slate-400">
              {shownHops.length} of {hops.length} hops shown
              {filtersActive ? ` · ${hops.length - shownHops.length} filtered out` : ''}.
              Filtering never renumbers hops or invents a direct route.
            </span>
          </div>
        </>)}

      {renderCard('map', 'Geo map',
        'Numbered hops in TTL order on the Topology world map (DB-IP Lite, approximate)',
        <>
          <div className="mb-3 flex flex-wrap items-center gap-2">
            <Button type="button" variant="secondary" onClick={() => setFitKey((k) => k + 1)}>Fit path</Button>
            <label className="flex items-center gap-2 text-sm">
              <input type="checkbox" checked={labels} onChange={(e) => setLabels(e.target.checked)} />
              Labels
            </label>
            {!live && (
              <Button type="button" variant="secondary" onClick={replay}>
                {replayTtl === null ? 'Replay path' : `Replaying hop ${replayTtl}…`}
              </Button>
            )}
            {replayTtl !== null && (
              <Button type="button" variant="secondary" onClick={() => setReplayTtl(null)}>Show whole path</Button>
            )}
          </div>
          <TracerouteGeoMap shownHops={shownHops} allHops={hops} selectedKey={selected}
            onSelect={(key) => setSelected(key === selected ? null : key)}
            labels={labels} fitKey={fitKey} replayTtl={replayTtl} attribution={attribution} />
          {segments.some((s) => s.asnLabel) && (
            <ul className="mt-2 list-disc space-y-1 pl-5 text-xs text-slate-600 dark:text-slate-300">
              {segments.filter((s) => s.asnLabel).map((s, i) => (
                <li key={i}>Network boundary at hop {s.to.hop.ttl}: {s.asnLabel}</li>
              ))}
            </ul>
          )}
          {notPlotted.length > 0 && (
            <div className="mt-3">
              <p className="text-xs font-medium uppercase tracking-wide text-slate-500 dark:text-slate-400">Not plotted</p>
              <div className="mt-1 flex flex-wrap gap-1.5">
                {notPlotted.map((h) => (
                  <button key={hopKey(h)} type="button" onClick={() => setSelected(hopKey(h))}
                    title={classifyHop(h).reason}
                    className="rounded-full border border-slate-300 px-2 py-1 text-xs dark:border-slate-600">
                    {h.ttl}. {h.responderIp ?? '* no reply'} — {classifyHop(h).reason}
                  </button>
                ))}
              </div>
            </div>
          )}
        </>)}

      {renderCard('path', 'Path', 'Source → hop cards → destination (select a hop for details)',
        <div className="grid grid-cols-1 gap-2 sm:grid-cols-2 lg:grid-cols-3 xl:grid-cols-4">
          <div className="min-w-0 rounded-lg border border-teal-200 bg-teal-50 px-3 py-2 dark:border-teal-900 dark:bg-teal-900/20">
            <p className="text-xs font-medium uppercase tracking-wide text-teal-700 dark:text-teal-300">Source</p>
            <p className="mt-0.5 break-words text-sm font-medium">{sourceLabel}</p>
          </div>
          {shownHops.map((h) => {
            const silent = !h.responderIp
            const isSelected = selected === hopKey(h)
            const cls = classifyHop(h)
            return (
              <button key={hopKey(h)} type="button"
                onClick={() => setSelected(isSelected ? null : hopKey(h))}
                aria-pressed={isSelected}
                className={`min-w-0 rounded-lg border px-3 py-2 text-left ${isSelected ? 'border-teal-600 bg-teal-50 dark:border-teal-500 dark:bg-teal-900/20' : 'border-slate-200 dark:border-slate-700'}`}>
                <span className="flex flex-wrap items-center gap-1.5">
                  <span className="text-xs font-medium uppercase tracking-wide text-slate-500 dark:text-slate-400">Hop {h.ttl}</span>
                  {h.isDestination && <Badge color="green">destination</Badge>}
                  {(h.isPrivate || h.scope === 'private') && <Badge color="slate">private</Badge>}
                  {h.scope === 'cgnat' && <Badge color="slate">CGNAT</Badge>}
                  {silent && <Badge color="amber">no reply</Badge>}
                  {!cls.plotted && !silent && <Badge color="slate">not plotted</Badge>}
                  {cls.plotted && cls.placement === 'country' && <Badge color="amber">country-only</Badge>}
                </span>
                <span className="mt-0.5 block break-all text-sm font-medium">
                  {silent ? '* — No reply' : h.responderName || h.responderIp}
                </span>
                {!silent && h.responderName && (
                  <span className="block break-all text-xs text-slate-500 dark:text-slate-400">{h.responderIp}</span>
                )}
                {asnText(h) && <span className="block break-words text-xs text-slate-600 dark:text-slate-300">{asnText(h)}</span>}
                {geoText(h) && <span className="block break-words text-xs text-slate-500 dark:text-slate-400">{geoText(h)}</span>}
                {!silent && (
                  <span className="mt-1 block text-xs text-slate-600 dark:text-slate-300">
                    avg {formatMs(h.avgMs)}
                    {h.jitterMs !== null ? ` · jitter ${formatMs(h.jitterMs)}` : ''}
                    {(h.lossPct ?? 0) > 0 ? ` · loss ${formatPct(h.lossPct)}` : ''}
                  </span>
                )}
                {!silent && h.avgMs !== null && maxAvg > 0 && (
                  <span className="mt-1 block h-1.5 overflow-hidden rounded bg-slate-200 dark:bg-slate-700">
                    <span className="block h-full bg-teal-600"
                      style={{ width: `${Math.max(2, Math.min(100, (h.avgMs / maxAvg) * 100))}%` }} />
                  </span>
                )}
              </button>
            )
          })}
          <div className="min-w-0 rounded-lg border border-slate-300 px-3 py-2 dark:border-slate-600">
            <p className="text-xs font-medium uppercase tracking-wide text-slate-500 dark:text-slate-400">Destination</p>
            <p className="mt-0.5 break-all text-sm font-medium">{destinationIp || destinationInput}</p>
            <p className="text-xs text-slate-500 dark:text-slate-400">
              {live ? 'Probing…' : reached ? 'Reached' : 'Not reached within the hop limit'}
            </p>
          </div>
        </div>)}

      {renderCard('hopDetails', 'Hop details',
        selectedHop ? `Hop ${selectedHop.ttl}` : 'Select a hop on the map, path or table',
        selectedHop ? (() => {
          const h = selectedHop
          const cls = classifyHop(h)
          const rows: [string, string][] = [
            ['Responder', h.responderIp ? `${h.responderName ? `${h.responderName} (${h.responderIp})` : h.responderIp}` : '* — No reply'],
            ['Address family / scope', [h.addressFamily, h.scope].filter(Boolean).join(' · ') || '—'],
            ['Approximate place', geoText(h) || '—'],
            ['Placement quality', `${cls.placement.replace('_', ' ')} — ${cls.reason}`],
            ['AS number', h.asn ? `AS${h.asn}` : '—'],
            ['Network / ASN organisation', h.asnOrg || '—'],
            ['Sent / received', h.sent !== null || h.received !== null ? `${h.sent ?? '—'} / ${h.received ?? '—'}` : '—'],
            ['Probe-reply loss', formatPct(h.lossPct)],
            ['Latency last / avg / best / worst',
              `${formatMs(h.lastMs)} / ${formatMs(h.avgMs)} / ${formatMs(h.bestMs)} / ${formatMs(h.worstMs)}`],
            ['Jitter', formatMs(h.jitterMs)],
            ['Reply types', h.replyTypes.join(', ') || '—'],
            ['Annotations', h.annotations.join(' ') || '—'],
            ['Geo data', h.geoEdition ? `DB-IP Lite edition ${h.geoEdition}` : attribution],
          ]
          return (
            <div>
              <dl className="grid grid-cols-1 gap-x-4 gap-y-2 text-sm sm:grid-cols-2">
                {rows.map(([label, value]) => (
                  <div key={label} className="min-w-0">
                    <dt className="text-xs text-slate-500 dark:text-slate-400">{label}</dt>
                    <dd className="break-words font-medium">{value}</dd>
                  </div>
                ))}
              </dl>
              <p className="mt-3 text-xs text-slate-500 dark:text-slate-400">
                “Network / ASN organisation” is the DB-IP ASN organisation — it is
                not a guaranteed consumer ISP name. WHOIS organisation is fetched
                only when you ask, for this hop only.
              </p>
              {h.responderIp && isPublicIp(h.responderIp) && (
                <div className="mt-2"><IntelButton target={h.responderIp} kind="ip" /></div>
              )}
            </div>
          )
        })() : (
          <p className="text-sm text-slate-500 dark:text-slate-400">
            No hop selected. Selecting a public hop shows its AS, network
            organisation, approximate place and measurements; WHOIS is fetched
            on selection only, never for every hop automatically.
          </p>
        ))}

      {renderCard('table', 'Hop table', `${shownHops.length} of ${hops.length} hops`,
        <>
          <div className="max-w-full overflow-x-auto">
            <table className="w-full min-w-[760px] text-sm">
              <thead>
                <tr className="border-b border-slate-200 text-left text-xs uppercase tracking-wide text-slate-500 dark:border-slate-700">
                  <th className="py-2 pr-2">Hop</th><th className="py-2 pr-2">Responder</th>
                  <th className="py-2 pr-2">Provider / place</th><th className="py-2 pr-2">Sent / received</th>
                  <th className="py-2 pr-2">Loss</th><th className="py-2 pr-2">Last</th>
                  <th className="py-2 pr-2">Avg</th><th className="py-2 pr-2">Best</th>
                  <th className="py-2 pr-2">Worst</th><th className="py-2">Jitter</th>
                </tr>
              </thead>
              <tbody>
                {shownHops.map((h) => (
                  <tr key={hopKey(h)} onClick={() => setSelected(hopKey(h))}
                    className={`cursor-pointer border-b border-slate-100 align-top dark:border-slate-800 ${selected === hopKey(h) ? 'bg-teal-50 dark:bg-teal-900/20' : ''}`}>
                    <td className="py-2 pr-2 font-medium">{h.ttl}</td>
                    <td className="max-w-56 break-all py-2 pr-2">
                      {h.responderIp ? (
                        <>
                          <span className="font-medium">{h.responderName || h.responderIp}</span>
                          {h.responderName && <span className="block text-xs text-slate-500 dark:text-slate-400">{h.responderIp}</span>}
                          {h.replyTypes.length > 0 && <span className="block text-xs text-slate-500 dark:text-slate-400">{h.replyTypes.join(', ')}</span>}
                          {h.annotations.length > 0 && <span className="block text-xs text-amber-700 dark:text-amber-300">{h.annotations.join(', ')}</span>}
                          {!classifyHop(h).plotted && <span className="block text-xs text-slate-500 dark:text-slate-400">{classifyHop(h).reason}</span>}
                        </>
                      ) : (
                        <span className="text-slate-500 dark:text-slate-400">* — No reply</span>
                      )}
                    </td>
                    <td className="max-w-56 break-words py-2 pr-2 text-slate-600 dark:text-slate-300">
                      {[asnText(h), geoText(h)].filter(Boolean).join(' · ') || '—'}
                    </td>
                    <td className="py-2 pr-2">{h.sent !== null || h.received !== null ? `${h.sent ?? '—'} / ${h.received ?? '—'}` : '—'}</td>
                    <td className="py-2 pr-2">{formatPct(h.lossPct)}</td>
                    <td className="py-2 pr-2">{formatMs(h.lastMs)}</td>
                    <td className="py-2 pr-2">{formatMs(h.avgMs)}</td>
                    <td className="py-2 pr-2">{formatMs(h.bestMs)}</td>
                    <td className="py-2 pr-2">{formatMs(h.worstMs)}</td>
                    <td className="py-2">{formatMs(h.jitterMs)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <p className="mt-2 text-xs text-slate-500 dark:text-slate-400">
            Loss is probe-reply loss at that hop. Jitter needs at least two replies;
            “—” means it could not be measured, not zero.
            {hasGeo && <> City locations for provider routers are approximate. {attribution}.</>}
          </p>
        </>)}

      {renderCard('interpretation', 'What this path shows', '',
        <>
          {notes.length > 0 && (
            <ul className="list-disc space-y-1 pl-5 text-sm text-slate-600 dark:text-slate-300">
              {notes.map((note, i) => <li key={`${note}-${i}`}>{note}</li>)}
            </ul>
          )}
          <ul className="mt-2 list-disc space-y-1 pl-5 text-xs text-slate-500 dark:text-slate-400">
            <li>This is the forward path from {sourceLabel}. Replies may return by a different route, and the map is not proof of the physical fibre route.</li>
            <li>A hop that does not reply is not necessarily down.</li>
            <li>Loss at a middle hop that does not continue to later hops is usually probe rate-limiting, not lost user traffic.</li>
            {(probeType === 'http' || probeType === 'https') && (
              <li>HTTP/HTTPS here means TCP probes to ports 80/443. MosNIC does not fetch the web page as part of the path probe.</li>
            )}
          </ul>
        </>)}

      {runId && otherRuns.length > 0 && renderCard('compare', 'Compare with an earlier run', '',
        <>
          <div className="flex flex-wrap items-end gap-2">
            <div className="min-w-0 flex-1 basis-56">
              <label htmlFor="traceroute-compare-run" className="mb-1 block text-sm font-medium">Earlier run</label>
              <select id="traceroute-compare-run" className={inputCls}
                value={compareId} onChange={(e) => setCompareId(e.target.value)}>
                <option value="">Choose a run…</option>
                {otherRuns.map((r) => (
                  <option key={String(r.id)} value={String(r.id)}>
                    {r.target} — {formatDateTime(r.created_at)} ({r.status})
                  </option>
                ))}
              </select>
            </div>
            <Button type="button" variant="secondary" disabled={!compareId || compareBusy}
              onClick={() => void compare()}>{compareBusy ? 'Comparing…' : 'Compare'}</Button>
          </div>
          <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
            Comparing runs to the same destination with the same probe type and
            source is the meaningful comparison; the server may refuse a misleading one.
          </p>
          {compareError && <div className="mt-2"><ErrorBox message={compareError} /></div>}
          {compareLines !== null &&
            (compareLines.length === 0 ? (
              <p className="mt-2 text-sm text-slate-600 dark:text-slate-300">No differences were reported between these runs.</p>
            ) : (
              <ul className="mt-2 list-disc space-y-1 pl-5 text-sm text-slate-600 dark:text-slate-300">
                {compareLines.map((line, i) => <li key={`${line}-${i}`} className="break-words">{line}</li>)}
              </ul>
            ))}
        </>)}
    </div>
  )
}

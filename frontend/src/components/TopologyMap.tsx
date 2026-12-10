/** Topology world map (MosNIC 1.30.14, topology-map brief Rev. 2
 *  §4 D3/D4/D8): Leaflet + react-leaflet v4 (the React 18 line),
 *  OpenStreetMap tiles, circle markers coloured by posture band
 *  (home distinct), traffic lines as curved arcs coloured by IOC
 *  verdict with the API's log-scaled width.
 *
 *  Honesty rules carried from the brief: only public IPs are ever
 *  plotted (the backend guarantees it; markers without coordinates
 *  are not drawn here either), a country-level placement gets a
 *  dashed outline and says so, city placements say they may be off,
 *  and grey lines mean "not checked", never "safe".
 */
import { useEffect, useMemo, useRef, useState } from 'react'
import { Link } from 'react-router-dom'
import { CircleMarker, MapContainer, Polyline, Popup } from 'react-leaflet'
import { arcPoints, clampPoint, FitBounds, OsmTileLayer, placementWording, type LatLng } from './geoMap'
import type { MapGeo, TopologyMapLine, TopologyMapMarker } from '../api/topologyMap'
import { formatMapBytes } from '../api/topologyMap'
import { SCORE_COLORS, scoreBand, type ScoreBand } from './Posture'
import { IntelButton, isPublicIp } from './IntelLookup'
import { formatDateTime } from './ui'

export const LINE_COLORS: Record<string, string> = {
  malicious: '#dc2626',
  clean: '#0d9488',
  not_checked: '#64748b',
}

const HOME_COLOR = '#2563eb'

export { arcPoints }

function geoPoint(geo: MapGeo | null | undefined): LatLng | null {
  if (!geo) return null
  const { latitude, longitude } = geo
  if (typeof latitude !== 'number' || typeof longitude !== 'number') return null
  if (!Number.isFinite(latitude) || !Number.isFinite(longitude)) return null
  return clampPoint(latitude, longitude)
}

function markerColor(marker: TopologyMapMarker): string {
  if (marker.kind === 'home') return HOME_COLOR
  const band = (marker.band as ScoreBand | null) ?? (typeof marker.score === 'number' ? scoreBand(marker.score) : null)
  return band && band in SCORE_COLORS ? SCORE_COLORS[band] : '#64748b'
}

function placeLabel(geo: MapGeo | null): string {
  if (!geo) return 'Location unknown'
  const parts = [geo.city, geo.region, geo.country_name || geo.country].filter(Boolean)
  return parts.length ? parts.join(', ') : 'Location unknown'
}

function verdictLabel(verdict: string): string {
  if (verdict === 'malicious') return 'Malicious'
  if (verdict === 'clean') return 'Clean'
  return 'Not checked'
}

export default function TopologyMap({
  markers,
  lines,
}: {
  markers: TopologyMapMarker[]
  lines: TopologyMapLine[]
}) {
  const [whois, setWhois] = useState<{ ip: string; n: number } | null>(null)
  const whoisRef = useRef<HTMLDivElement>(null)

  // The WHOIS modal must live outside the Leaflet panes: Leaflet
  // transforms its panes, which would trap the modal's fixed
  // positioning inside the popup, and its z-indexes (400–1000)
  // would cover it. So the popup's WHOIS button asks this component
  // to render the real IntelButton beside the map (clipped to
  // nothing, in its own stacking context above the panes) and
  // clicks it once — the modal then opens over the whole page.
  useEffect(() => {
    if (whois) whoisRef.current?.querySelector('button')?.click()
  }, [whois])

  const plottedMarkers = useMemo(
    () =>
      markers
        .map((marker) => ({ marker, point: geoPoint(marker.geo) }))
        .filter((x): x is { marker: TopologyMapMarker; point: LatLng } => x.point !== null),
    [markers],
  )
  const plottedLines = useMemo(
    () =>
      lines
        .map((line) => {
          const from = geoPoint(line.src_geo)
          const to = geoPoint(line.dst_geo)
          return from && to ? { line, points: arcPoints(from, to) } : null
        })
        .filter((x): x is { line: TopologyMapLine; points: LatLng[] } => x !== null),
    [lines],
  )
  const allPoints = useMemo<LatLng[]>(() => {
    const pts: LatLng[] = plottedMarkers.map((x) => x.point)
    for (const { points } of plottedLines) {
      pts.push(points[0], points[points.length - 1])
    }
    return pts
  }, [plottedMarkers, plottedLines])

  return (
    <div className="relative w-full max-w-full">
      <MapContainer
        center={[24, 8]}
        zoom={2}
        minZoom={2}
        scrollWheelZoom
        worldCopyJump
        className="mosnic-topology-map z-0 h-[420px] w-full max-w-full sm:h-[560px]"
        aria-label="World map of public IP addresses and traffic lines"
      >
        <OsmTileLayer />
        <FitBounds points={allPoints} />
        {plottedLines.map(({ line, points }, i) => (
          <Polyline
            key={`${line.src_ip}-${line.dst_ip}-${i}`}
            positions={points}
            pathOptions={{
              color: LINE_COLORS[line.verdict] ?? LINE_COLORS.not_checked,
              weight: Math.max(1, Math.min(8, line.width_px || 1)),
              opacity: 0.75,
            }}
          >
            <Popup>
              <div className="text-sm">
                <p className="font-semibold">
                  {line.src_label || line.src_ip} → {line.dst_label || line.dst_ip}
                </p>
                <p className="font-mono text-xs">
                  {line.src_ip} → {line.dst_ip}
                </p>
                <p className="mt-1">
                  {formatMapBytes(line.bytes)} · {(line.packets ?? 0).toLocaleString()} packets ·{' '}
                  {(line.flow_count ?? 0).toLocaleString()} flow{line.flow_count === 1 ? '' : 's'}
                </p>
                <p>
                  Verdict: <span className="font-medium">{verdictLabel(line.verdict)}</span>
                </p>
              </div>
            </Popup>
          </Polyline>
        ))}
        {plottedMarkers.map(({ marker, point }) => {
          const geo = marker.geo
          const isHome = marker.kind === 'home'
          const countryOnly = geo?.placement === 'country'
          return (
            <CircleMarker
              key={`${marker.kind}-${marker.ip}-${marker.device_id ?? marker.finding_id ?? ''}`}
              center={point}
              radius={isHome ? 10 : 6 + Math.min(marker.open_ports ?? 0, 20) * 0.3}
              pathOptions={{
                color: isHome ? '#1e3a8a' : markerColor(marker),
                weight: isHome ? 3 : 2,
                dashArray: countryOnly ? '4 3' : undefined,
                fillColor: markerColor(marker),
                fillOpacity: 0.85,
              }}
            >
              <Popup>
                <div className="min-w-44 text-sm">
                  <p className="font-semibold">{isHome ? 'You — home' : marker.label || marker.hostname || marker.ip}</p>
                  <p className="font-mono text-xs">{marker.ip}</p>
                  {marker.hostname && marker.hostname !== marker.label && <p>{marker.hostname}</p>}
                  <p className="mt-1">{placeLabel(geo)}</p>
                  {placementWording(geo?.placement) && (
                    <p className="text-xs">{placementWording(geo?.placement)}</p>
                  )}
                  {geo && (geo.asn !== null || geo.asn_org) && (
                    <p className="mt-1">
                      {geo.asn !== null ? `AS${geo.asn}` : ''}
                      {geo.asn !== null && geo.asn_org ? ' · ' : ''}
                      {geo.asn_org ?? ''}
                    </p>
                  )}
                  {typeof marker.open_ports === 'number' && <p>Open ports: {marker.open_ports}</p>}
                  {geo?.fetched_at && (
                    <p className="mt-1 text-xs">
                      Location checked {formatDateTime(geo.fetched_at)}
                      {geo.cached ? ' · Cached' : ''}
                    </p>
                  )}
                  <div className="mt-2 flex flex-wrap items-center gap-2">
                    {marker.device_id !== null && marker.device_id !== undefined && (
                      <Link to={`/devices/${marker.device_id}`} className="font-medium text-teal-700 hover:underline">
                        Open device
                      </Link>
                    )}
                    {marker.finding_id !== null && marker.finding_id !== undefined && (
                      <Link
                        to={`/vulnerabilities?host=${encodeURIComponent(marker.ip)}`}
                        className="font-medium text-teal-700 hover:underline"
                      >
                        Open finding
                      </Link>
                    )}
                    {isPublicIp(marker.ip) && (
                      <button
                        type="button"
                        className="rounded-lg bg-slate-200 px-2 py-1 text-xs font-medium text-slate-900 hover:bg-slate-300"
                        title={`Show WHOIS and DNS information for ${marker.ip}`}
                        aria-label={`Show WHOIS and DNS information for ${marker.ip}`}
                        onClick={() => setWhois({ ip: marker.ip, n: Date.now() })}
                      >
                        WHOIS / DNS
                      </button>
                    )}
                  </div>
                </div>
              </Popup>
            </CircleMarker>
          )
        })}
      </MapContainer>
      {whois && (
        <div ref={whoisRef} className="relative z-[1100] h-0 w-0 overflow-hidden">
          <IntelButton key={`${whois.ip}-${whois.n}`} target={whois.ip} kind="ip" />
        </div>
      )}
    </div>
  )
}

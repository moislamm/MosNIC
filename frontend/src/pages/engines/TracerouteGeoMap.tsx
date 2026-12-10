/**
 * Visual traceroute geo map: numbered hop markers in TTL order on
 * the shared Topology world-map primitives (geoMap.tsx — Leaflet,
 * OpenStreetMap tiles, DB-IP Lite data, curved arcs, fit-bounds).
 * Private/CGNAT/silent/no-geo hops are never plotted; segments
 * across them (or across filtered-out hops) are dashed connectors.
 */
import { useMemo } from 'react'
import L from 'leaflet'
import { CircleMarker, MapContainer, Marker, Polyline, Popup, Tooltip } from 'react-leaflet'
import { arcPoints, DBIP_ATTRIBUTION, FitBounds, OsmTileLayer, placementWording } from '../../components/geoMap'
import { formatMs, formatPct, type Hop } from './traceroute'
import { buildSegments, classifyHop, plottedHops } from './tracerouteGeo'

export function hopKey(h: Hop): string {
  return `${h.ttl}:${h.responderIp ?? '*'}`
}

function numberedIcon(ttl: number, kind: 'hop' | 'destination' | 'selected'): L.DivIcon {
  const bg = kind === 'destination' ? '#16a34a' : kind === 'selected' ? '#0f766e' : '#2563eb'
  const size = kind === 'destination' ? 30 : 24
  return L.divIcon({
    className: 'mosnic-traceroute-marker',
    html: `<span style="display:flex;align-items:center;justify-content:center;width:${size}px;height:${size}px;border-radius:9999px;background:${bg};color:#fff;font-size:12px;font-weight:700;border:2px solid #fff;box-shadow:0 1px 4px rgba(0,0,0,.4)">${ttl}</span>`,
    iconSize: [size, size],
    iconAnchor: [size / 2, size / 2],
  })
}

export default function TracerouteGeoMap({
  shownHops,
  allHops,
  selectedKey,
  onSelect,
  labels,
  fitKey,
  replayTtl,
  attribution,
}: {
  shownHops: Hop[]
  allHops: Hop[]
  selectedKey: string | null
  onSelect: (key: string) => void
  labels: boolean
  fitKey: number
  /** Replay: only plot hops with TTL <= this (null = whole path). */
  replayTtl: number | null
  attribution: string
}) {
  const visible = useMemo(
    () => (replayTtl === null ? shownHops : shownHops.filter((h) => h.ttl <= replayTtl)),
    [shownHops, replayTtl],
  )
  const plotted = useMemo(() => plottedHops(visible), [visible])
  const segments = useMemo(() => buildSegments(visible, allHops), [visible, allHops])
  const points = useMemo(() => plotted.map((p) => p.point), [plotted])
  const boundaryTtls = useMemo(
    () => new Set(segments.filter((s) => s.asnBoundary).map((s) => s.to.hop.ttl)),
    [segments],
  )

  if (plotted.length === 0) {
    return (
      <div className="rounded-lg border border-dashed border-slate-300 px-4 py-6 text-center text-sm text-slate-500 dark:border-slate-600 dark:text-slate-400">
        No hops can be plotted on the map yet — private, CGNAT, silent and
        no-geo hops are shown in the path and table below, never given an
        invented location. {attribution || DBIP_ATTRIBUTION}.
      </div>
    )
  }

  return (
    <div className="relative w-full max-w-full">
      <MapContainer
        center={[24, 8]}
        zoom={2}
        minZoom={2}
        scrollWheelZoom
        worldCopyJump
        className="mosnic-topology-map z-0 h-[380px] w-full max-w-full sm:h-[480px]"
        aria-label="World map of the traceroute path, hops numbered in TTL order"
      >
        <OsmTileLayer />
        <FitBounds points={points} fitKey={fitKey} />
        {segments.map((seg, i) => (
          <Polyline
            key={`${hopKey(seg.from.hop)}-${hopKey(seg.to.hop)}-${i}`}
            positions={arcPoints(seg.from.point, seg.to.point)}
            pathOptions={{
              color: seg.asnBoundary ? '#d97706' : '#0d9488',
              weight: seg.asnBoundary ? 4 : 3,
              opacity: 0.85,
              dashArray: seg.dashed ? '6 6' : undefined,
            }}
          >
            <Popup>
              <div className="text-sm">
                <p className="font-semibold">
                  Hop {seg.from.hop.ttl} → hop {seg.to.hop.ttl}
                </p>
                {seg.dashed && (
                  <p>
                    Dashed connector — hop{seg.skippedTtls.length === 1 ? '' : 's'}{' '}
                    {seg.skippedTtls.join(', ') || 'in between'} not plotted
                    (private, silent, no geo, or filtered out). This is not
                    evidence of a direct route between these places.
                  </p>
                )}
                {seg.asnLabel && <p>Network boundary: {seg.asnLabel}</p>}
              </div>
            </Popup>
          </Polyline>
        ))}
        {plotted.map(({ hop, point, placement }) => {
          const key = hopKey(hop)
          const isSelected = selectedKey === key
          const place = [hop.city, hop.region, hop.countryName ?? hop.countryCode]
            .filter(Boolean).join(', ')
          return (
            <span key={key}>
              {placement === 'country' && (
                <CircleMarker
                  center={point}
                  radius={16}
                  pathOptions={{ color: '#64748b', weight: 2, dashArray: '4 3', fillOpacity: 0.08 }}
                />
              )}
              {boundaryTtls.has(hop.ttl) && (
                <CircleMarker
                  center={point}
                  radius={19}
                  pathOptions={{ color: '#d97706', weight: 2, dashArray: '2 4', fillOpacity: 0 }}
                />
              )}
              <Marker
                position={point}
                icon={numberedIcon(hop.ttl, hop.isDestination ? 'destination' : isSelected ? 'selected' : 'hop')}
                eventHandlers={{ click: () => onSelect(key) }}
                keyboard
                title={`Hop ${hop.ttl}: ${hop.responderIp ?? ''}`}
              >
                {labels && (
                  <Tooltip permanent direction="top" offset={[0, -14]} opacity={0.9}>
                    {hop.ttl}. {place || hop.responderIp}
                    {hop.asn ? ` · AS${hop.asn}` : ''}
                  </Tooltip>
                )}
                <Popup>
                  <div className="min-w-44 text-sm">
                    <p className="font-semibold">
                      Hop {hop.ttl}{hop.isDestination ? ' — destination' : ''}
                    </p>
                    <p className="font-mono text-xs">{hop.responderIp}</p>
                    {hop.responderName && <p>{hop.responderName}</p>}
                    {place && <p className="mt-1">{place}</p>}
                    {placementWording(placement) && (
                      <p className="text-xs">{placementWording(placement)}</p>
                    )}
                    {(hop.asn || hop.asnOrg) && (
                      <p className="mt-1">
                        {hop.asn ? `AS${hop.asn}` : ''}{hop.asn && hop.asnOrg ? ' · ' : ''}{hop.asnOrg ?? ''}
                      </p>
                    )}
                    <p className="mt-1">
                      avg {formatMs(hop.avgMs)} · jitter {formatMs(hop.jitterMs)} ·
                      probe-reply loss {formatPct(hop.lossPct)}
                    </p>
                    <p className="mt-1 text-xs">{classifyHop(hop).reason}. {attribution || DBIP_ATTRIBUTION}.</p>
                  </div>
                </Popup>
              </Marker>
            </span>
          )
        })}
      </MapContainer>
      <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
        Locations are approximate (provider registration / point of presence, not
        the exact router). Dashed segments cross hops that cannot be plotted.
        Amber rings mark ASN/network boundaries. {attribution || DBIP_ATTRIBUTION};
        map © OpenStreetMap contributors.
      </p>
    </div>
  )
}

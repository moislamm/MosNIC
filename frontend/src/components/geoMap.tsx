/**
 * Shared world-map primitives (Topology map 1.30.14; reused by the
 * visual traceroute geo map): Leaflet/react-leaflet v4, OpenStreetMap
 * tiles with attribution, curved arcs, fit-bounds discipline and the
 * approximate-placement wording. DB-IP Lite is the only geo source;
 * no sign-up or API key anywhere in this stack.
 */
import { useEffect, useRef } from 'react'
import { TileLayer, useMap } from 'react-leaflet'
import 'leaflet/dist/leaflet.css'

export type LatLng = [number, number]

export const OSM_TILE_URL = 'https://{s}.tile.openstreetmap.org/{z}/{x}/{y}.png'
export const OSM_ATTRIBUTION = '&copy; OpenStreetMap contributors'
export const DBIP_ATTRIBUTION = 'IP Geolocation by DB-IP'

export function clampPoint(lat: number, lng: number): LatLng {
  return [Math.max(-85, Math.min(85, lat)), Math.max(-180, Math.min(180, lng))]
}

/** Curved arc between two points: a quadratic Bézier sampled in
 *  lat/lng space, bowed perpendicular to the chord. The
 *  antimeridian is handled simply: a destination more than 180°
 *  away is shifted by 360° so the arc takes the short way, and
 *  every sampled point is clamped back into the world — the arc
 *  runs to the map edge instead of sweeping across the whole map. */
export function arcPoints(from: LatLng, to: LatLng, samples = 32): LatLng[] {
  let [lat2, lng2] = to
  const [lat1, lng1] = from
  if (lng2 - lng1 > 180) lng2 -= 360
  if (lng1 - lng2 > 180) lng2 += 360
  const dLat = lat2 - lat1
  const dLng = lng2 - lng1
  const dist = Math.hypot(dLat, dLng)
  if (dist < 0.01) return [from, to]
  const bow = Math.min(dist * 0.22, 28)
  const ctrlLat = (lat1 + lat2) / 2 + (-dLng / dist) * bow
  const ctrlLng = (lng1 + lng2) / 2 + (dLat / dist) * bow
  const points: LatLng[] = []
  for (let i = 0; i <= samples; i += 1) {
    const t = i / samples
    const a = (1 - t) * (1 - t)
    const b = 2 * (1 - t) * t
    const c = t * t
    points.push(clampPoint(
      a * lat1 + b * ctrlLat + c * lat2,
      a * lng1 + b * ctrlLng + c * lng2,
    ))
  }
  return points
}

/** Fit the view to the plotted points once they load (and again
 *  only when the set of points actually changes, so live re-polls
 *  of the same data never yank the map away from the user).
 *  `fitKey` forces a refit (the Fit path button); `enabled=false`
 *  leaves manual pan/zoom alone. */
export function FitBounds({
  points,
  fitKey = 0,
  enabled = true,
  maxZoom = 6,
}: {
  points: LatLng[]
  fitKey?: number
  enabled?: boolean
  maxZoom?: number
}) {
  const map = useMap()
  const signature = points.map((p) => `${p[0].toFixed(3)},${p[1].toFixed(3)}`).join(';')
  const fittedFor = useRef('')
  useEffect(() => {
    if (!enabled || !points.length) return
    const key = `${fitKey}:${signature}`
    if (fittedFor.current === key) return
    fittedFor.current = key
    if (points.length === 1) {
      map.setView(points[0], Math.max(map.getZoom(), 5))
    } else {
      map.fitBounds(points, { padding: [36, 36], maxZoom })
    }
    // points identity changes every render; signature is the trigger.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [map, signature, fitKey, enabled, maxZoom])
  return null
}

export function OsmTileLayer() {
  return <TileLayer url={OSM_TILE_URL} attribution={OSM_ATTRIBUTION} />
}

/** Honest placement wording shared by both maps. */
export function placementWording(placement: string | null | undefined): string | null {
  if (placement === 'country') return 'Approximate — placed at the country centre.'
  if (placement === 'city') return 'Approximate — city location may be off.'
  return null
}

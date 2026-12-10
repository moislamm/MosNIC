/**
 * @vitest-environment jsdom
 *
 * Dashboard registry mirror + chart types (MosNIC 1.30.20):
 * FALLBACK_REGISTRY is the full 57-widget mirror (56 + TACACS+ server 1.38.0) (42 existing incl.
 * the four traffic widgets the stale 38-entry mirror missed, plus
 * the 9 new widgets), chart metadata resolves per widget, and the
 * layout `chart_type` field silent-drops bad entries exactly like
 * the backend validator.
 */
import { describe, expect, it } from 'vitest'
import {
  DEFAULT_LAYOUT,
  FALLBACK_REGISTRY,
  chartTypeFor,
  entryChartTypes,
  entryDefaultChartType,
  entryDefaultDisplay,
  entryModes,
  normaliseWidgetsResponse,
  parseLayout,
  type WidgetEntry,
} from './dashboard'

function entry(key: string): WidgetEntry {
  const def = FALLBACK_REGISTRY.find((w) => w.key === key)
  if (!def) throw new Error(`no fallback entry ${key}`)
  return { ...def, visible: false, size: def.default_size, label: def.title }
}

describe('fallback registry mirror (1.30.20)', () => {
  it('has 57 widgets with unique keys, all hidden by default', () => {
    expect(FALLBACK_REGISTRY).toHaveLength(57)
    expect(new Set(FALLBACK_REGISTRY.map((w) => w.key)).size).toBe(57)
    expect(DEFAULT_LAYOUT.hidden).toHaveLength(57)
    expect(DEFAULT_LAYOUT.chart_type).toEqual({})
  })

  it('includes the four traffic widgets and the nine new widgets', () => {
    const keys = FALLBACK_REGISTRY.map((w) => w.key)
    for (const k of [
      'traffic-top-talkers',
      'traffic-top-apps',
      'traffic-over-time',
      'traffic-top-domains',
      'neighbours-summary',
      'firewall-summary',
      'sweep-summary',
      'wmi-summary',
      'zeroconf-summary',
      'banner-summary',
      'correlation-summary',
      'ioc-summary',
      'topology-summary',
      'engine-netexec-summary',
      'engine-bloodhound-summary',
      'engine-traceroute-summary',
    ]) {
      expect(keys).toContain(k)
    }
  })

  it('scopes the seven method widgets to Deep Discovery, IOC/topology to all', () => {
    for (const k of [
      'neighbours-summary',
      'firewall-summary',
      'sweep-summary',
      'wmi-summary',
      'zeroconf-summary',
      'banner-summary',
      'correlation-summary',
    ]) {
      expect(entry(k).scope).toBe('deep-discovery')
    }
    expect(entry('ioc-summary').scope).toBe('all')
    expect(entry('ioc-summary').permission).toBe('findings.view')
    expect(entry('topology-summary').scope).toBe('all')
    expect(entry('topology-summary').permission).toBe('inventory.view')
  })

  it('master-scan-progress is available', () => {
    expect(entry('master-scan-progress').available).toBe(true)
  })
})

describe('chart metadata', () => {
  it('offers only the forms each widget data can draw, with the right default', () => {
    const cases: [string, string[], string][] = [
      ['posture', ['trend', 'line', 'bar'], 'trend'],
      ['chart-hosts-discovered', ['trend', 'line', 'bar'], 'trend'],
      ['chart-top-ports', ['bar', 'pie'], 'bar'],
      ['chart-os', ['pie', 'bar'], 'pie'],
      ['chart-scan-outcomes', ['pie', 'bar'], 'pie'],
      ['chart-severity-donut', ['pie', 'bar'], 'pie'],
      ['chart-top-services', ['bar', 'pie'], 'bar'],
      ['patch-status', ['pie', 'bar'], 'pie'],
      ['config-drift-summary', ['pie', 'bar'], 'pie'],
      ['syslog-ingest', ['trend', 'line', 'bar'], 'trend'],
      ['flow-summary', ['trend', 'line', 'bar'], 'trend'],
      ['traffic-top-talkers', ['bar', 'pie'], 'bar'],
      ['traffic-top-apps', ['bar', 'pie'], 'bar'],
      ['traffic-top-domains', ['bar', 'pie'], 'bar'],
      ['traffic-over-time', ['trend', 'line', 'bar'], 'line'],
    ]
    for (const [key, types, def] of cases) {
      expect(entryChartTypes(entry(key)), key).toEqual(types)
      expect(entryDefaultChartType(entry(key)), key).toBe(def)
      expect(entryModes(entry(key)), key).toEqual(['stats', 'graphical', 'both'])
    }
  })

  it('newly chartable summary widgets keep the stats display default', () => {
    for (const k of ['patch-status', 'config-drift-summary', 'syslog-ingest', 'flow-summary']) {
      expect(entryDefaultDisplay(entry(k)), k).toBe('stats')
    }
    expect(entryDefaultDisplay(entry('traffic-over-time'))).toBe('graphical')
    expect(entryDefaultDisplay(entry('traffic-top-talkers'))).toBe('both')
  })

  it('non-chartable widgets offer no chart choice', () => {
    expect(entryChartTypes(entry('neighbours-summary'))).toEqual([])
    expect(entryDefaultChartType(entry('neighbours-summary'))).toBeNull()
    expect(chartTypeFor(DEFAULT_LAYOUT, entry('neighbours-summary'))).toBeNull()
  })

  it('explicit server chart metadata wins over the mirror', () => {
    const e = { ...entry('chart-os'), chart_types: ['bar' as const], default_chart_type: 'bar' as const }
    expect(entryChartTypes(e)).toEqual(['bar'])
    expect(entryDefaultChartType(e)).toBe('bar')
    const none = { ...entry('chart-os'), chart_types: [] as never[] }
    expect(entryChartTypes(none)).toEqual([])
  })
})

describe('layout chart_type silent drops', () => {
  it('keeps a valid non-default choice', () => {
    const layout = parseLayout({ hidden: [], chart_type: { 'chart-os': 'bar', posture: 'line' } })
    expect(layout.chart_type).toEqual({ 'chart-os': 'bar', posture: 'line' })
    expect(chartTypeFor(layout, entry('chart-os'))).toBe('bar')
  })

  it('drops unknown widget, unknown value, unoffered form and the default', () => {
    const layout = parseLayout({
      hidden: [],
      chart_type: {
        'no-such-widget': 'pie',
        'chart-os': 'banana',
        'chart-os2': 'pie',
        'chart-top-ports': 'trend',
        posture: 'trend',
        'traffic-over-time': 'line',
        'neighbours-summary': 'pie',
      },
    })
    expect(layout.chart_type).toEqual({})
  })

  it('a pre-1.30.20 layout parses with an empty chart_type', () => {
    expect(parseLayout({ hidden: [] }).chart_type).toEqual({})
    expect(parseLayout(null).chart_type).toEqual({})
    expect(parseLayout(null).hidden).toHaveLength(57)
  })
})

describe('normaliseWidgetsResponse chart metadata', () => {
  it('renders traffic widgets from the server registry with chart fields', () => {
    const { widgets } = normaliseWidgetsResponse(
      {
        widgets: [
          {
            key: 'traffic-over-time',
            title: 'Traffic over time',
            permission: 'traffic.view',
            kind: 'range-aware',
            visible: true,
            chart_types: ['trend', 'line', 'bar'],
            default_chart_type: 'line',
            modes: ['stats', 'graphical', 'both'],
            default_display: 'graphical',
          },
        ],
        custom_widgets: [],
      },
      DEFAULT_LAYOUT,
    )
    expect(widgets).toHaveLength(57)
    const traffic = widgets.find((w) => w.key === 'traffic-over-time')
    expect(traffic?.visible).toBe(true)
    expect(traffic?.chart_types).toEqual(['trend', 'line', 'bar'])
    expect(traffic?.default_chart_type).toBe('line')
  })

  it('falls back to the mirror chart metadata when the server omits it', () => {
    const { widgets } = normaliseWidgetsResponse({ widgets: [], custom_widgets: [] }, DEFAULT_LAYOUT)
    const flow = widgets.find((w) => w.key === 'flow-summary')
    expect(flow?.chart_types).toEqual(['trend', 'line', 'bar'])
    expect(flow?.default_chart_type).toBe('trend')
    expect(flow?.modes).toEqual(['stats', 'graphical', 'both'])
    expect(flow?.default_display).toBe('stats')
  })
})

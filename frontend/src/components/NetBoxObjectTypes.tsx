/**
 * NetBox write-back object-type filter (1.35.5): checkboxes + presets
 * for what discoveries/inventory write back. Dependency-aware —
 * prerequisites (e.g. interfaces + devices for IP addresses) are
 * auto-included and shown locked until the dependent type is removed.
 * Mirrors OBJECT_TYPES / OBJECT_TYPE_DEPS in the backend service.
 */
import { Badge } from './ui'

export interface ObjectTypeEntry {
  id: string
  label: string
  hint: string
  requires: string[]
}

export const OBJECT_TYPE_CATALOGUE: ObjectTypeEntry[] = [
  { id: 'devices', label: 'Devices', hint: 'Discovered devices, with site, type, role and tag.', requires: ['supporting'] },
  { id: 'interfaces', label: 'Interfaces', hint: 'Device interfaces. Auto-includes devices.', requires: ['devices', 'supporting'] },
  { id: 'ip_addresses', label: 'IP addresses', hint: 'Interface IP addresses. Auto-includes interfaces and devices.', requires: ['interfaces', 'devices', 'supporting'] },
  { id: 'prefixes', label: 'Prefixes', hint: 'Prefixes from interface masks, scoped to the site.', requires: ['supporting'] },
  { id: 'vlans', label: 'VLANs', hint: 'VLANs seen on devices, scoped to the site.', requires: ['supporting'] },
  { id: 'modules', label: 'Modules', hint: 'SNMP entity modules. Auto-includes devices and the module type/bay catalogue.', requires: ['devices', 'supporting'] },
  { id: 'platforms', label: 'Platforms', hint: 'Operating-system platforms from discovery.', requires: ['supporting'] },
  { id: 'neighbours', label: 'CDP/LLDP neighbours', hint: 'Neighbour-only devices seen via CDP/LLDP. Auto-includes devices.', requires: ['devices', 'supporting'] },
  { id: 'cables', label: 'Cables', hint: 'Cables from CDP/LLDP links. Auto-includes interfaces, devices and neighbours.', requires: ['interfaces', 'devices', 'neighbours', 'supporting'] },
  { id: 'supporting', label: 'Supporting catalogue objects', hint: 'Tag, site, tenant, manufacturer, device type and role. Required ones are always auto-included; selecting this also plans optional ones (tenant).', requires: [] },
]

export const OBJECT_TYPE_PRESETS: { id: string; label: string; types: string[] }[] = [
  { id: 'devices_only', label: 'Devices only', types: ['devices', 'supporting'] },
  { id: 'devices_and_ips', label: 'Devices + IPs', types: ['devices', 'interfaces', 'ip_addresses', 'supporting'] },
  { id: 'ipam_only', label: 'IPAM only', types: ['prefixes', 'vlans', 'supporting'] },
  { id: 'full_inventory', label: 'Full inventory', types: OBJECT_TYPE_CATALOGUE.map((e) => e.id) },
]

const ORDER = OBJECT_TYPE_CATALOGUE.map((e) => e.id)

export function effectiveObjectTypes(selected: string[]): string[] {
  const effective = new Set(selected)
  let changed = true
  while (changed) {
    changed = false
    for (const entry of OBJECT_TYPE_CATALOGUE) {
      if (!effective.has(entry.id)) continue
      for (const dep of entry.requires) {
        if (!effective.has(dep)) {
          effective.add(dep)
          changed = true
        }
      }
    }
  }
  return ORDER.filter((id) => effective.has(id))
}

/** Stored setting value -> selection; null = never saved (legacy). */
export function parseObjectTypes(value: string | null | undefined): string[] | null {
  if (!value) return null
  try {
    const parsed = JSON.parse(value)
    if (Array.isArray(parsed)) {
      return ORDER.filter((id) => parsed.includes(id))
    }
  } catch {
    /* fall through */
  }
  return null
}

/** Pre-filter behaviour as a selection, from the legacy toggles. */
export function legacyObjectTypes(legacy: {
  prefix_bootstrap: boolean
  neighbour_creation: boolean
  cable_creation: boolean
}): string[] {
  const selected = ['devices', 'interfaces', 'ip_addresses', 'vlans', 'modules', 'platforms', 'supporting']
  if (legacy.prefix_bootstrap) selected.push('prefixes')
  if (legacy.neighbour_creation) selected.push('neighbours')
  if (legacy.cable_creation) selected.push('cables')
  return ORDER.filter((id) => selected.includes(id))
}

export function objectTypeLabel(id: string): string {
  return OBJECT_TYPE_CATALOGUE.find((e) => e.id === id)?.label ?? id
}

export default function NetBoxObjectTypes({
  value,
  legacy,
  onChange,
  disabled,
}: {
  /** Stored JSON string; '' means never saved (legacy behaviour). */
  value: string
  legacy: { prefix_bootstrap: boolean; neighbour_creation: boolean; cable_creation: boolean }
  onChange: (value: string) => void
  disabled?: boolean
}) {
  const configured = parseObjectTypes(value)
  const selected = configured ?? legacyObjectTypes(legacy)
  const effective = effectiveObjectTypes(selected)
  const autoIncluded = effective.filter((id) => !selected.includes(id))

  const save = (next: string[]) =>
    onChange(JSON.stringify(ORDER.filter((id) => next.includes(id))))

  return (
    <div>
      <div className="mb-2 flex flex-wrap gap-2">
        {OBJECT_TYPE_PRESETS.map((preset) => (
          <button
            key={preset.id}
            type="button"
            disabled={disabled}
            onClick={() => save(preset.types)}
            className="rounded-full border border-slate-300 px-3 py-1 text-xs font-medium hover:border-teal-500 hover:text-teal-700 disabled:opacity-50 dark:border-slate-700 dark:hover:text-teal-300"
          >
            {preset.label}
          </button>
        ))}
        <button
          type="button"
          disabled={disabled}
          onClick={() => save([])}
          className="rounded-full border border-slate-300 px-3 py-1 text-xs font-medium hover:border-teal-500 hover:text-teal-700 disabled:opacity-50 dark:border-slate-700 dark:hover:text-teal-300"
        >
          Nothing
        </button>
      </div>
      <div className="grid gap-2 sm:grid-cols-2">
        {OBJECT_TYPE_CATALOGUE.map((entry) => {
          const isSelected = selected.includes(entry.id)
          const isAuto = autoIncluded.includes(entry.id)
          return (
            <label key={entry.id} className="flex items-start gap-2 text-sm">
              <input
                type="checkbox"
                className="mt-0.5 h-4 w-4 accent-teal-600"
                checked={isSelected || isAuto}
                disabled={disabled || isAuto}
                onChange={(e) =>
                  save(
                    e.target.checked
                      ? [...selected, entry.id]
                      : selected.filter((id) => id !== entry.id),
                  )
                }
              />
              <span>
                {entry.label}{' '}
                {isAuto && <Badge color="slate">auto-included</Badge>}
                <span className="block text-xs text-slate-500 dark:text-slate-400">
                  {entry.hint}
                </span>
              </span>
            </label>
          )
        })}
      </div>
      <p className="mt-2 text-xs text-slate-500 dark:text-slate-400">
        {configured === null
          ? 'Not customised yet — this matches the current write-back behaviour. Changing a tick saves an explicit selection.'
          : effective.length === 0
            ? 'Nothing selected — write-back will plan no objects.'
            : `Will write back: ${effective.map(objectTypeLabel).join(', ')}.`}
        {autoIncluded.length > 0 &&
          ` Auto-included prerequisites: ${autoIncluded.map(objectTypeLabel).join(', ')}.`}
      </p>
    </div>
  )
}

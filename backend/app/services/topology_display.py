"""Flexible Topology display options (1.35.11).

One canonical, bounded shape shared by the per-user saved defaults
(``topology_display_defaults``) and the Topology page.  The parser is
deliberately forgiving about *stored* values (a corrupt row must not
break the page) while ``validate_topology_display_defaults`` is the
strict save path used by PUT /my-settings: unknown fields and bad
enum values are a 400, never silently stored.

Display choices are presentation only.  They never trigger a scan,
never change discovery data and never invent a site/vulnerability:
unknown dimensions render as the explicit value ``Unknown`` /
``Unassigned`` in the UI.
"""
from __future__ import annotations

import json

TOPOLOGY_DISPLAY_PRESETS = (
    "default", "inventory", "risk", "services", "discovery", "custom")
TOPOLOGY_LABEL_FIELDS = (
    "ip", "hostname", "hostname_ip", "vendor", "mac", "subnet",
    "status", "class", "site", "os", "vulnerability", "services")
TOPOLOGY_SUBLABEL_FIELDS = (
    "hostname", "ip", "vendor", "mac", "subnet", "os", "status",
    "class", "site", "source", "scan_profile", "vulnerability",
    "services", "none")
TOPOLOGY_DIMENSIONS = (
    "score", "status", "subnet", "vendor", "device_class",
    "device_type", "os", "site", "vulnerability", "kev", "source",
    "scan_profile", "service")
TOPOLOGY_GROUP_DIMENSIONS = ("none",) + tuple(
    d for d in TOPOLOGY_DIMENSIONS if d != "score")
TOPOLOGY_BADGES = (
    "vulnerability", "kev", "ports", "services", "status", "source",
    "class", "site", "drift")
TOPOLOGY_LAYERS = (
    "labels", "badges", "edges", "subnet_nodes", "service_edges",
    "neighbour_edges", "flow_edges")
TOPOLOGY_FILTER_FIELDS = (
    "search", "subnet", "vendor", "mac", "scan_id", "profile",
    "source", "severity", "device_class", "status", "site", "os",
    "port", "service", "vlan", "method")
TOPOLOGY_SEVERITIES = ("critical", "high", "medium", "low", "info", "none")

TOPOLOGY_DISPLAY_DEFAULTS = {
    "preset": "default",
    "label_field": "ip",
    "sublabel_field": "hostname",
    "colour_by": "score",
    "group_by": "none",
    "badges": ["vulnerability", "kev"],
    "layers": {
        "labels": True,
        "badges": True,
        "edges": True,
        "subnet_nodes": True,
        "service_edges": True,
        "neighbour_edges": True,
        "flow_edges": True,
    },
    "filters": {field: "" for field in TOPOLOGY_FILTER_FIELDS} | {
        "kev_only": False,
        "min_vulnerabilities": 0,
    },
}

_PRESET_OVERRIDES = {
    "inventory": {
        "label_field": "hostname_ip", "sublabel_field": "vendor",
        "colour_by": "device_class", "group_by": "subnet",
        "badges": ["status", "class", "site"],
    },
    "risk": {
        "label_field": "hostname_ip", "sublabel_field": "vulnerability",
        "colour_by": "vulnerability", "group_by": "vulnerability",
        "badges": ["vulnerability", "kev", "drift"],
    },
    "services": {
        "label_field": "ip", "sublabel_field": "services",
        "colour_by": "service", "group_by": "service",
        "badges": ["ports", "services"],
    },
    "discovery": {
        "label_field": "hostname_ip", "sublabel_field": "source",
        "colour_by": "source", "group_by": "scan_profile",
        "badges": ["source", "status"],
    },
}


def _loads(value):
    if isinstance(value, dict):
        return value
    if isinstance(value, str) and value.strip():
        try:
            parsed = json.loads(value)
        except ValueError:
            return {}
        return parsed if isinstance(parsed, dict) else {}
    return {}


def _clean(raw: dict, *, strict: bool) -> dict:
    allowed = {"preset", "label_field", "sublabel_field", "colour_by",
               "group_by", "badges", "layers", "filters"}
    unknown = sorted(set(raw) - allowed)
    if strict and unknown:
        raise ValueError(
            "topology_display_defaults has unknown field(s): "
            + ", ".join(unknown))

    preset = str(raw.get("preset") or "default").strip().lower()
    if preset not in TOPOLOGY_DISPLAY_PRESETS:
        if strict:
            raise ValueError(
                "topology_display_defaults.preset must be one of: "
                + ", ".join(TOPOLOGY_DISPLAY_PRESETS))
        preset = "default"

    out = json.loads(json.dumps(TOPOLOGY_DISPLAY_DEFAULTS))
    out["preset"] = preset
    if preset in _PRESET_OVERRIDES:
        out.update(json.loads(json.dumps(_PRESET_OVERRIDES[preset])))

    def enum(field, values):
        if field not in raw:
            return
        value = str(raw.get(field) or "").strip().lower()
        if value not in values:
            if strict:
                raise ValueError(
                    f"topology_display_defaults.{field} must be one of: "
                    + ", ".join(values))
            return
        out[field] = value

    enum("label_field", TOPOLOGY_LABEL_FIELDS)
    enum("sublabel_field", TOPOLOGY_SUBLABEL_FIELDS)
    enum("colour_by", TOPOLOGY_DIMENSIONS)
    enum("group_by", TOPOLOGY_GROUP_DIMENSIONS)

    if "badges" in raw:
        badges = raw.get("badges")
        if not isinstance(badges, list):
            if strict:
                raise ValueError(
                    "topology_display_defaults.badges must be a list")
        else:
            cleaned = []
            for badge in badges:
                value = str(badge).strip().lower()
                if value not in TOPOLOGY_BADGES:
                    if strict:
                        raise ValueError(
                            "topology_display_defaults.badges has unknown "
                            f"badge {value!r}")
                    continue
                if value not in cleaned:
                    cleaned.append(value)
            out["badges"] = cleaned[:6]

    if "layers" in raw:
        layers = raw.get("layers")
        if not isinstance(layers, dict):
            if strict:
                raise ValueError(
                    "topology_display_defaults.layers must be an object")
        else:
            unknown_layers = sorted(set(layers) - set(TOPOLOGY_LAYERS))
            if strict and unknown_layers:
                raise ValueError(
                    "topology_display_defaults.layers has unknown "
                    "field(s): " + ", ".join(unknown_layers))
            for layer in TOPOLOGY_LAYERS:
                if layer in layers:
                    if not isinstance(layers[layer], bool):
                        if strict:
                            raise ValueError(
                                "topology_display_defaults.layers."
                                f"{layer} must be true or false")
                        continue
                    out["layers"][layer] = layers[layer]

    if "filters" in raw:
        filters = raw.get("filters")
        if not isinstance(filters, dict):
            if strict:
                raise ValueError(
                    "topology_display_defaults.filters must be an object")
        else:
            allowed_filters = set(TOPOLOGY_FILTER_FIELDS) | {
                "kev_only", "min_vulnerabilities"}
            unknown_filters = sorted(set(filters) - allowed_filters)
            if strict and unknown_filters:
                raise ValueError(
                    "topology_display_defaults.filters has unknown "
                    "field(s): " + ", ".join(unknown_filters))
            for field in TOPOLOGY_FILTER_FIELDS:
                if field not in filters:
                    continue
                value = str(filters[field] or "").strip()
                if len(value) > 200:
                    if strict:
                        raise ValueError(
                            "topology_display_defaults.filters."
                            f"{field} is too long")
                    value = value[:200]
                if field == "severity" and value:
                    value = value.lower()
                    if value not in TOPOLOGY_SEVERITIES:
                        if strict:
                            raise ValueError(
                                "topology_display_defaults.filters.severity "
                                "must be one of: "
                                + ", ".join(TOPOLOGY_SEVERITIES))
                        value = ""
                out["filters"][field] = value
            if "kev_only" in filters:
                if not isinstance(filters["kev_only"], bool):
                    if strict:
                        raise ValueError(
                            "topology_display_defaults.filters.kev_only "
                            "must be true or false")
                else:
                    out["filters"]["kev_only"] = filters["kev_only"]
            if "min_vulnerabilities" in filters:
                value = filters["min_vulnerabilities"]
                if isinstance(value, bool) or not isinstance(value, int) \
                        or value < 0 or value > 100000:
                    if strict:
                        raise ValueError(
                            "topology_display_defaults.filters."
                            "min_vulnerabilities must be a whole number "
                            "from 0 to 100000")
                else:
                    out["filters"]["min_vulnerabilities"] = value
    return out


def parse_topology_display_defaults(value) -> dict:
    """Effective display defaults; bad stored fields fall back safely."""
    return _clean(_loads(value), strict=False)


def validate_topology_display_defaults(value) -> dict:
    """Strict save-path validation for PUT /my-settings."""
    if isinstance(value, str):
        if not value.strip():
            return parse_topology_display_defaults(None)
        try:
            value = json.loads(value)
        except ValueError:
            raise ValueError(
                "topology_display_defaults must be a JSON object")
    if not isinstance(value, dict):
        raise ValueError("topology_display_defaults must be an object")
    return _clean(value, strict=True)

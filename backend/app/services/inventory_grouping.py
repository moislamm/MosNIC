"""Inventory grouping + pagination helpers (pure functions, no DB).

Used by GET /devices/groups and GET /devices (server-side grouping
keys) and unit-tested with 2,000 synthetic devices — the same logic
the frontend's group panel relies on, so a grouping bug shows up in
pytest before it ever reaches the UI.

Group-by keys (the only ones the API accepts):
  subnet — /24 of an IPv4 address (first three octets), /64 for IPv6
  type   — device_type as stored, "Unclassified" when absent
  vendor — mac_vendor, "Unknown" when absent
  os     — os_name, "Unknown" when absent
  status — status as stored ("active" / "inactive" / "unknown")
  trusted — "Trusted" / "Unknown device" from the trusted flag
(A6, Alembic 0020: "type" is the new device_type column; "trusted"
exposes the rogue-device flag as a grouping key.)
"""
from __future__ import annotations

import ipaddress

GROUP_BY_KEYS = ("subnet", "type", "vendor", "os", "status", "trusted", "class", "tag", "drift", "patch")

# Suggested device types for the Edit modal / API validation. The
# column is free-form (any short label is accepted); these are the
# enterprise defaults shown in the UI. "Unclassified" is the display
# label for a NULL device_type, never stored.
DEVICE_TYPES = ("server", "workstation", "network", "printer", "iot",
                "mobile", "vm", "other")


def subnet_of(ip: str | None) -> str:
    """The /24 (IPv4) or /64 (IPv6) network string for an address.
    Unparseable / missing addresses group under "Unknown"."""
    if not ip:
        return "Unknown"
    try:
        addr = ipaddress.ip_address(str(ip).strip())
    except ValueError:
        return "Unknown"
    if isinstance(addr, ipaddress.IPv4Address):
        return str(ipaddress.ip_network(f"{addr}/24", strict=False))
    return str(ipaddress.ip_network(f"{addr}/64", strict=False))


def _get(device, field: str):
    """Read a field off a dict or an object (Device row / test double)."""
    if isinstance(device, dict):
        return device.get(field)
    return getattr(device, field, None)


def group_key(device, group_by: str) -> str:
    """The group key for one device under the given group-by."""
    if group_by == "subnet":
        return subnet_of(_get(device, "ip"))
    if group_by == "type":
        return _get(device, "device_type") or "Unclassified"
    if group_by == "trusted":
        return "Trusted" if _get(device, "trusted") else "Unknown device"
    if group_by == "vendor":
        return _get(device, "mac_vendor") or "Unknown"
    if group_by == "os":
        return _get(device, "os_name") or "Unknown"
    if group_by == "status":
        return _get(device, "status") or "unknown"
    if group_by == "class":
        # A10 (Alembic 0023): the asset class name, "Unclassified"
        # when the device has no class. Dicts carry "asset_class" as
        # a string; Device rows carry the relationship object.
        name = _get(device, "asset_class")
        if name is not None and not isinstance(name, str):
            name = getattr(name, "name", None)
        return name or "Unclassified"
    if group_by == "tag":
        # A10: a device can carry many tags, so grouping by tag
        # counts each device ONCE, under its first tag
        # (alphabetical). The groups still sum to the device total —
        # the reconciliation the Inventory page displays — but a
        # multi-tagged device appears in one tag group only. The
        # per-tag device counts (every device carrying the tag) are
        # what GET /tags returns instead.
        tags = _get(device, "tags")
        if isinstance(tags, (list, tuple)) and tags:
            return sorted(str(t) for t in tags)[0]
        return "Untagged"
    if group_by == "drift":
        # 1.29.0 Config drift: worst open drift severity for the
        # device ("critical" | "high" | "medium" | "low" | "info"),
        # "none" when it has no open drift finding. Dicts carry
        # "drift_state" (GET /devices/groups builds them from the
        # owner-scoped worst-severity map); Device rows never carry
        # it, so they group under "none" unless the caller attached
        # one — the endpoint always passes dicts.
        return _get(device, "drift_state") or "none"
    if group_by == "patch":
        # 1.30.0 audit G1: worst patch state for the device
        # ("vulnerable-kev" | "vulnerable" | "ok" | "unknown" |
        # "not-covered"). Dicts carry "patch_state" (GET
        # /devices/groups builds them from the bulk-computed map);
        # a dict without one groups under "unknown" — the same
        # state the patch rollup assigns a device with no version
        # data at all (services/patch._rollup_state).
        return _get(device, "patch_state") or "unknown"
    raise ValueError(f"Unknown group_by: {group_by!r} (expected one of {', '.join(GROUP_BY_KEYS)})")


def group_devices(devices, group_by: str) -> list[dict]:
    """Group rows into [{key, label, count}] sorted by count desc,
    then label asc. `devices` may be dicts or Device rows; only the
    grouping field is read, so 2,000 rows group in milliseconds."""
    if group_by not in GROUP_BY_KEYS:
        raise ValueError(f"Unknown group_by: {group_by!r} (expected one of {', '.join(GROUP_BY_KEYS)})")
    counts: dict[str, int] = {}
    for d in devices:
        k = group_key(d, group_by)
        counts[k] = counts.get(k, 0) + 1
    groups = [{"key": k, "label": k, "count": c} for k, c in counts.items()]
    groups.sort(key=lambda g: (-g["count"], g["label"]))
    return groups


def group_devices_2level(devices, group_by: str, subgroup_by: str) -> list[dict]:
    """Two-level grouping (A6): [{key, label, count, subgroups:
    [{key, label, count}]}]. The top-level counts are identical to
    group_devices() for the same rows, and each group's subgroups sum
    to the group's count — the reconciliation the Inventory page
    displays ("groups total = list total")."""
    if group_by not in GROUP_BY_KEYS or subgroup_by not in GROUP_BY_KEYS:
        raise ValueError(f"group_by/subgroup_by must be one of {', '.join(GROUP_BY_KEYS)}")
    if group_by == subgroup_by:
        raise ValueError("subgroup_by must differ from group_by")
    top: dict[str, dict[str, int]] = {}
    for d in devices:
        k = group_key(d, group_by)
        sk = group_key(d, subgroup_by)
        top.setdefault(k, {})
        top[k][sk] = top[k].get(sk, 0) + 1
    groups = []
    for k, subs in top.items():
        sub_list = [{"key": sk, "label": sk, "count": c} for sk, c in subs.items()]
        sub_list.sort(key=lambda g: (-g["count"], g["label"]))
        groups.append({"key": k, "label": k, "count": sum(subs.values()), "subgroups": sub_list})
    groups.sort(key=lambda g: (-g["count"], g["label"]))
    return groups


def filter_devices_by_group(devices, group_by: str, group: str) -> list:
    """The client-side mirror of the server's group filter (used by
    tests and by the frontend's group-checkbox bookkeeping): keep only
    devices whose group key equals `group`."""
    if group_by not in GROUP_BY_KEYS:
        raise ValueError(f"Unknown group_by: {group_by!r}")
    return [d for d in devices if group_key(d, group_by) == group]


def paginate(items: list, page: int, page_size: int) -> tuple[list, int, int]:
    """Slice one page out of a list. Returns (page_items, total,
    total_pages). Page is clamped to [1, total_pages]; page_size is
    clamped to [1, 500] (the API's own limit cap)."""
    total = len(items)
    size = max(1, min(int(page_size), 500))
    total_pages = max(1, (total + size - 1) // size)
    p = max(1, min(int(page), total_pages))
    start = (p - 1) * size
    return items[start:start + size], total, total_pages

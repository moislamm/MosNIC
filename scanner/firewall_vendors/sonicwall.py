"""SonicWall SonicOS collector (1.31.0, brief 3.8) — read-only.

Auth shape reuses the proven config-drift client
(backend/app/services/config_drift/vendors/sonicwall.py): POST
/api/sonicos/auth with HTTP Basic; SonicOS may return a bearer
token (JSON ``token`` field or ``token``/``Authorization`` header),
in which case later GETs use Bearer, otherwise they keep using
Basic (RFC-2617 access must be enabled on the box). The SonicOS
API is disabled by default on the appliance; an auth failure is
reported as a plain note, never raised.

Only GETs after the auth POST. Secrets/tokens are never returned
or logged.
"""
from __future__ import annotations

try:
    from . import _common
except ImportError:  # pragma: no cover - direct module import
    from scanner.firewall_vendors import _common

VENDOR = "sonicwall"

FORBIDDEN_API_COMMANDS = (
    "create access-rule", "update access-rule", "delete access-rule",
    "create nat-policy", "update nat-policy", "delete nat-policy",
    "create address-object", "update address-object",
    "delete address-object", "commit", "apply", "restart",
    "POST /api/sonicos/access-rules", "POST /api/sonicos/nat-policies",
)
# Brief 3.8 SSH fallback names; collect() itself is API-only.
SSH_ALLOW_LIST = ("show current-config", "show firewall-rules")

_ENDPOINTS = (
    ("access_rules", "/api/sonicos/access-rules/ipv4"),
    ("nat_policies", "/api/sonicos/nat-policies/ipv4"),
    ("address_objects", "/api/sonicos/address-objects/ipv4"),
    ("address_groups", "/api/sonicos/address-groups/ipv4"),
    ("service_objects", "/api/sonicos/service-objects"),
    ("zones", "/api/sonicos/zones"),
    ("system_status", "/api/sonicos/reporting/status/system"),
)


def _unwrap(data, *keys):
    """SonicOS wraps rows: {key: [{ipv4: {...}}, ...]} or a bare list."""
    if isinstance(data, dict):
        for key in keys:
            if isinstance(data.get(key), list):
                data = data[key]
                break
        else:
            # Single-object payloads (status) stay dicts for callers.
            return data
    if not isinstance(data, list):
        return []
    rows = []
    for row in data:
        if isinstance(row, dict) and isinstance(row.get("ipv4"), dict):
            merged = dict(row["ipv4"])
            for k, v in row.items():
                if k != "ipv4":
                    merged.setdefault(k, v)
            rows.append(merged)
        elif isinstance(row, dict):
            rows.append(row)
    return rows


def _addr(node) -> str:
    """Nested SonicOS address/service node -> plain string.

    Shapes: {"address": {"any": true}} / {"address": {"name": X}} /
    {"address": {"group": G}} / {"name": X} / {"any": true} / "X".
    """
    if node is None:
        return ""
    if isinstance(node, (str, int)):
        return str(node)
    if isinstance(node, list):
        return ",".join(filter(None, (_addr(n) for n in node)))
    if isinstance(node, dict):
        if _common.truthy(node.get("any")):
            return "any"
        for key in ("name", "group", "host", "ip", "fqdn"):
            if node.get(key):
                return str(node[key])
        for key in ("address", "service", "original", "translated"):
            if key in node:
                got = _addr(node[key])
                if got:
                    return got
        return _common.join_values(node)
    return str(node)


def parse_access_rules(data) -> list:
    rules = []
    for idx, row in enumerate(_unwrap(data, "access_rules", "rules")):
        source = row.get("source") or {}
        dest = row.get("destination") or {}
        service = _addr(row.get("service")) or "Any"
        rules.append(_common.make_rule(
            VENDOR, idx,
            ref=row.get("uuid") or row.get("id") or "",
            name=row.get("name") or row.get("comment") or "",
            source=_addr(source) or "any",
            destination=_addr(dest) or "any",
            service=service,
            port=_addr(source.get("port")) if isinstance(source, dict) else "",
            protocol=row.get("protocol") or "any",
            action=row.get("action") or "allow",
            enabled=_common.truthy(row.get("enable", row.get("enabled")), True),
            log=(_common.truthy(row.get("logging"))
                 if "logging" in row else None),
            description=row.get("comment") or "",
            zone_from=row.get("from") or row.get("from_zone") or "",
            zone_to=row.get("to") or row.get("to_zone") or "",
        ))
    return rules


def parse_nat_policies(data) -> list:
    nats = []
    for idx, row in enumerate(_unwrap(data, "nat_policies", "policies")):
        src = row.get("source") or {}
        dst = row.get("destination") or {}
        svc = row.get("service") or {}

        def _pick(node, *keys):
            if isinstance(node, dict):
                for k in keys:
                    if node.get(k) is not None:
                        return _addr(node[k])
            return ""

        orig_src = (_pick(src, "original") or _addr(row.get("original_source"))
                    or _addr(src) or "any")
        trans_src = (_pick(src, "translated")
                     or _addr(row.get("translated_source")))
        orig_dst = (_pick(dst, "original")
                    or _addr(row.get("original_destination")) or _addr(dst))
        trans_dst = (_pick(dst, "translated")
                     or _addr(row.get("translated_destination")))
        translated = trans_dst or trans_src
        kind = "dnat" if trans_dst and trans_dst != orig_dst else "snat"
        nats.append(_common.make_nat(
            VENDOR, idx,
            ref=row.get("uuid") or row.get("id") or row.get("name") or "",
            kind=kind, source=orig_src, destination=orig_dst,
            translated=translated,
            port=_pick(svc, "original") or _addr(svc),
            enabled=_common.truthy(row.get("enable", row.get("enabled")), True),
            interface=row.get("inbound") or row.get("outbound") or "",
        ))
    return nats


def _object_value(row) -> str:
    for key in ("host", "network", "range", "fqdn", "mac"):
        node = row.get(key)
        if isinstance(node, dict):
            if node.get("ip"):
                return str(node["ip"])
            if node.get("subnet"):
                mask = node.get("mask") or node.get("netmask") or ""
                return f"{node['subnet']}/{mask}" if mask else str(node["subnet"])
            if node.get("begin"):
                return f"{node['begin']}-{node.get('end', '')}"
            got = _addr(node)
            if got:
                return got
        elif node:
            return str(node)
    return _addr(row.get("address"))


def parse_address_objects(data) -> list:
    return [_common.make_object("address", row.get("name") or "",
                                 value=_object_value(row))
            for row in _unwrap(data, "address_objects", "objects")
            if row.get("name")]


def parse_address_groups(data) -> list:
    objects = []
    for row in _unwrap(data, "address_groups", "groups"):
        members = []
        for key in ("address_object", "address_objects", "members"):
            node = row.get(key)
            if isinstance(node, dict):
                node = node.get("ipv4") or node.get("name") or []
            if isinstance(node, list):
                members.extend(_addr(m) for m in node)
            elif node:
                members.append(_addr(node))
        if row.get("name"):
            objects.append(_common.make_object(
                "address-group", row["name"],
                members=[m for m in members if m]))
    return objects


def parse_service_objects(data) -> list:
    objects = []
    for row in _unwrap(data, "service_objects", "services"):
        port = row.get("port") or {}
        if isinstance(port, dict) and port.get("begin") is not None:
            value = (str(port["begin"]) if port.get("begin") == port.get("end")
                     else f"{port['begin']}-{port.get('end', '')}")
        else:
            value = _addr(port)
        proto = row.get("protocol") or ""
        if row.get("name"):
            objects.append(_common.make_object(
                "service", row["name"],
                value=f"{proto}/{value}".strip("/")))
    return objects


def parse_zones(data) -> list:
    zones = []
    for row in _unwrap(data, "zones"):
        if row.get("name"):
            zones.append({"name": str(row["name"]),
                          "type": str(row.get("security_type")
                                      or row.get("type") or ""),
                          "vendor": VENDOR})
    return zones


def parse_system_status(data) -> dict:
    """Model/firmware only — serials and licences stay out."""
    if not isinstance(data, dict):
        return {}
    node = data.get("system") if isinstance(data.get("system"), dict) else data
    out = {}
    for src, dst in (("model", "model"), ("product", "model"),
                     ("firmware_version", "firmware"),
                     ("firmware", "firmware"), ("version", "firmware")):
        if node.get(src) and dst not in out:
            out[dst] = str(node[src])
    return out


def collect(cred, host, timeout=10, transport=None, ssh_runner=None) -> dict:
    result = _common.empty_result()
    cred = cred or {}
    ids = cred.get("identifiers") or {}
    username = str(cred.get("username") or ids.get("username") or "")
    secret = str(cred.get("secret") or "")
    if not username or not secret:
        result["notes"].append(
            "not collected — SonicWall username/password credential needed")
        return result
    base = _common.base_url_for(cred, host or "")
    if not base or base in ("https://", "http://"):
        result["notes"].append(
            "not collected — SonicWall host/base_url needed")
        return result

    client = _common.http_client(base, timeout=timeout, transport=transport,
                                 auth=(username, secret))
    try:
        try:
            resp = client.post("/api/sonicos/auth", json={"override": True})
        except Exception as exc:  # noqa: BLE001 - never-raise contract
            result["notes"].append(_common.safe_error(
                exc, "SonicWall unreachable: "))
            return result
        if resp.status_code in (401, 403):
            result["notes"].append(
                f"SonicWall auth failed: HTTP {resp.status_code} "
                "(check the credential and that the SonicOS API is enabled)")
            return result
        if resp.status_code != 200:
            result["notes"].append(
                f"SonicWall auth failed: HTTP {resp.status_code} "
                "(is the SonicOS API enabled on the appliance?)")
            return result
        result["authenticated"] = True
        token = ""
        try:
            body = resp.json()
            if isinstance(body, dict):
                token = str(body.get("token") or "")
        except (ValueError, TypeError):
            token = ""
        if not token:
            token = (resp.headers.get("token")
                     or resp.headers.get("Authorization") or "")
            token = token.removeprefix("Bearer ").strip()
        if token:
            client.close()
            client = _common.http_client(
                base, timeout=timeout, transport=transport,
                headers={"Authorization": f"Bearer {token}"})
        # else: keep the Basic-auth client for the GETs.

        payloads = {}
        for name, path in _ENDPOINTS:
            try:
                got = client.get(path)
            except Exception as exc:  # noqa: BLE001
                result["notes"].append(_common.safe_error(
                    exc, f"SonicWall {name} failed: "))
                continue
            if got.status_code != 200:
                result["notes"].append(
                    f"SonicWall {name} not collected: HTTP {got.status_code}")
                continue
            try:
                payloads[name] = got.json()
            except (ValueError, TypeError):
                result["notes"].append(
                    f"SonicWall {name} returned non-JSON data")
    finally:
        try:
            client.close()
        except Exception:
            pass

    result["rules"] = parse_access_rules(payloads.get("access_rules"))
    result["nats"] = parse_nat_policies(payloads.get("nat_policies"))
    result["objects"] = (
        parse_address_objects(payloads.get("address_objects"))
        + parse_address_groups(payloads.get("address_groups"))
        + parse_service_objects(payloads.get("service_objects")))
    result["zones"] = parse_zones(payloads.get("zones"))
    status = parse_system_status(payloads.get("system_status"))
    evidence = "SonicOS API authenticated (POST /api/sonicos/auth 200)"
    if status.get("model"):
        evidence += f"; model {status['model']}"
    if status.get("firmware"):
        evidence += f"; firmware {status['firmware']}"
    result["evidence"] = evidence
    return result

"""Shared plumbing for multi-vendor firewall collectors (1.31.0).

Every vendor module exposes:
  VENDOR, FORBIDDEN_API_COMMANDS, SSH_ALLOW_LIST
  collect(cred, host, timeout=10, transport=None, ssh_runner=None) -> dict
      {rules, nats, objects, vpns, zones, interfaces, ha, notes,
       evidence, authenticated}
  pure parse_* functions (harness fixtures in, shared shape out)

Read-only always: GETs plus auth/query POSTs that are reads.
Secrets are never returned, logged or stored; a VPN PSK becomes
psk_set=True, never the value.
"""
from __future__ import annotations

import re


def empty_result() -> dict:
    return {"rules": [], "nats": [], "objects": [], "vpns": [],
            "zones": [], "interfaces": [], "ha": [], "notes": [],
            "evidence": "", "authenticated": False}


def http_client(base_url: str, timeout: int = 10, transport=None,
                headers: dict | None = None, auth=None):
    import httpx
    kwargs: dict = {"base_url": (base_url or "").rstrip("/"),
                    "timeout": timeout, "verify": False,
                    "trust_env": False, "headers": headers or {}}
    if auth is not None:
        kwargs["auth"] = auth
    if transport is not None:
        kwargs["transport"] = transport
    return httpx.Client(**kwargs)


def safe_error(exc: Exception, prefix: str = "") -> str:
    """Secret-safe error: class + truncated message, query strings
    stripped (a PAN-OS URL can carry a key)."""
    text = str(exc)[:200]
    if "?" in text:
        text = text.split("?", 1)[0]
    return f"{prefix}{type(exc).__name__}: {text}" if text else f"{prefix}{type(exc).__name__}"


def truthy(value, default: bool = False) -> bool:
    if value is None:
        return default
    if isinstance(value, bool):
        return value
    return str(value).strip().lower() in ("1", "true", "yes", "on", "enabled", "enable", "up")


def to_int(value, default=None):
    try:
        return int(str(value).strip())
    except (TypeError, ValueError):
        return default


def join_values(value) -> str:
    """Vendor list/dict/scalar -> comma string; empty -> 'any' handled by caller."""
    if value is None:
        return ""
    if isinstance(value, (list, tuple)):
        return ",".join(join_values(v) for v in value if join_values(v))
    if isinstance(value, dict):
        for key in ("name", "value", "address", "ip", "network", "host"):
            if value.get(key):
                return str(value[key])
        return ",".join(str(v) for v in value.values()
                        if isinstance(v, (str, int)) and str(v))
    return str(value).strip()


def norm_action(value) -> str:
    v = str(value or "").strip().lower()
    return {"allow": "allow", "accept": "allow", "permit": "allow",
            "pass": "allow", "deny": "deny", "drop": "deny",
            "block": "deny", "reject": "deny", "reset": "deny",
            "reset-both": "deny", "reset-client": "deny",
            "reset-server": "deny"}.get(v, v or "allow")


def make_rule(vendor: str, idx: int, *, ref="", name="", source="any",
              destination="any", service="", port="", protocol="any",
              action="allow", enabled=True, log=None, hit_count=None,
              last_hit_at=None, description="", interface="",
              source_port="", zone_from="", zone_to="") -> dict:
    return {
        "rule_uuid": str(ref or f"{vendor}-{idx}"),
        "vendor_ref": str(ref or ""),
        "order_index": idx,
        "name": str(name or ""),
        "source": join_values(source) or "any",
        "destination": join_values(destination) or "any",
        "service": join_values(service),
        "port": join_values(port),
        "protocol": str(protocol or "any").lower(),
        "action": norm_action(action),
        "enabled": bool(enabled),
        "log": log,
        "hit_count": hit_count,
        "last_hit_at": last_hit_at,
        "description": str(description or name or ""),
        "vendor": vendor,
        "interface": str(interface or zone_from or ""),
        "source_port": join_values(source_port),
        "zone_from": str(zone_from or ""),
        "zone_to": str(zone_to or ""),
    }


def make_nat(vendor: str, idx: int, *, ref="", kind="snat", source="any",
             destination="", translated="", port="", enabled=True,
             interface="") -> dict:
    return {"nat_id": str(ref or f"{vendor}-nat-{idx}"),
            "vendor_ref": str(ref or ""), "kind": str(kind or "snat"),
            "source": join_values(source) or "any",
            "destination": join_values(destination),
            "translated": join_values(translated),
            "port": join_values(port), "enabled": bool(enabled),
            "interface": str(interface or ""), "vendor": vendor}


def make_object(kind: str, name: str, members=None, value="") -> dict:
    if members is None:
        members = [value] if value else []
    if isinstance(members, (str, int)):
        members = [str(members)]
    return {"kind": str(kind or "object"), "name": str(name or ""),
            "members": [join_values(m) for m in members if join_values(m)],
            "value": join_values(value)}


def make_vpn(vendor: str, idx: int, *, ref="", name="", kind="ipsec",
             peer="", status="unknown", psk_set=None) -> dict:
    st = str(status or "unknown").lower()
    if st in ("up", "established", "active", "connected", "online", "true", "1"):
        st = "up"
    elif st in ("down", "inactive", "disconnected", "offline", "false", "0"):
        st = "down"
    out = {"tunnel_id": str(ref or name or f"{vendor}-vpn-{idx}"),
           "vendor_ref": str(ref or ""), "name": str(name or ""),
           "kind": str(kind or "ipsec"), "peer": join_values(peer),
           "status": st, "uptime_seconds": None,
           "bytes_in": None, "bytes_out": None, "vendor": vendor}
    if psk_set is not None:
        out["psk_set"] = bool(psk_set)
    return out


_SECRET_KEY_RE = re.compile(
    r"(password|passwd|psk|pre[_-]?shared|shared[_-]?secret|secret|"
    r"api[_-]?key|token|community|passphrase|private[_-]?key)", re.I)


def strip_secrets(obj):
    """Recursively replace secret-named values with 'set'."""
    if isinstance(obj, dict):
        return {k: ("set" if _SECRET_KEY_RE.search(str(k)) and v not in (None, "", False)
                    else strip_secrets(v)) for k, v in obj.items()}
    if isinstance(obj, list):
        return [strip_secrets(v) for v in obj]
    return obj


def base_url_for(cred: dict, host: str, default_port: int | None = None,
                 scheme: str = "https") -> str:
    ids = cred.get("identifiers") or {}
    url = str(cred.get("base_url") or ids.get("base_url") or "").strip()
    if url:
        return url.rstrip("/")
    if host.startswith(("http://", "https://")):
        return host.rstrip("/")
    return f"{scheme}://{host}" + (f":{default_port}" if default_port else "")

"""Fortinet FortiOS (FortiGate) firewall collector (1.31.0, brief 3.2).

Primary: REST API v2 with a Bearer API token (the config-drift
FortiOS client proved the Bearer shape). ``GET
/api/v2/monitor/system/status`` is the fingerprint; policy, address,
VIP, central SNAT, IPsec, interface and zone collections follow.

Fallback: SSH read-only allow-list via the ``ssh_runner`` seam,
parsing ``show firewall policy`` config text best-effort when the
API yields no rules.

Read-only always: GETs only. The token is never returned or logged;
a VPN pre-shared key, if a payload ever carries one, becomes
``psk_set`` only.
"""
from __future__ import annotations

import re

from scanner.firewall_vendors import _common

VENDOR = "fortios"

FORBIDDEN_API_COMMANDS = (
    "PUT", "PATCH", "DELETE",
    "/api/v2/monitor/system/config/restore",
    "/api/v2/monitor/system/firmware",
    "execute reboot", "execute shutdown", "execute factoryreset",
    "config firewall policy", "set status disable",
)

SSH_ALLOW_LIST = (
    "get system status",
    "show firewall policy",
    "show firewall address",
    "show vpn ipsec phase1-interface",
)


def _results(payload) -> list:
    if isinstance(payload, dict):
        results = payload.get("results")
        if isinstance(results, list):
            return [r for r in results if isinstance(r, dict)]
        if isinstance(results, dict):
            return [results]
    if isinstance(payload, list):
        return [r for r in payload if isinstance(r, dict)]
    return []


def _names(value) -> list:
    """FortiOS [{name: x}, ...] / scalar -> [x, ...]."""
    if isinstance(value, list):
        out = []
        for item in value:
            if isinstance(item, dict):
                name = item.get("name") or item.get("interface-name") \
                    or item.get("range") or ""
            else:
                name = str(item)
            if name:
                out.append(str(name))
        return out
    return [str(value)] if value else []


def _hit_count(entry):
    for key in ("hit-count", "hit_count", "hits", "hitcount"):
        if entry.get(key) is not None:
            return _common.to_int(entry.get(key))
    return None


# ------------------------------------------------------------------- parsers

def parse_status(payload) -> dict:
    rows = _results(payload)
    row = rows[0] if rows else (payload if isinstance(payload, dict) else {})
    info = {}
    for key, out in (("model_name", "model"), ("model", "model"),
                     ("version", "version"), ("hostname", "hostname"),
                     ("serial", "serial")):
        if row.get(key) and out not in info:
            info[out] = str(row[key])
    return info


def parse_policies(payload) -> list:
    rules = []
    for idx, entry in enumerate(_results(payload)):
        logtraffic = str(entry.get("logtraffic") or "").lower()
        rules.append(_common.make_rule(
            VENDOR, idx,
            ref=entry.get("policyid") or entry.get("uuid") or "",
            name=entry.get("name") or "",
            source=_names(entry.get("srcaddr")) or ["any"],
            destination=_names(entry.get("dstaddr")) or ["any"],
            service=_names(entry.get("service")),
            action=entry.get("action") or "accept",
            enabled=str(entry.get("status") or "enable").lower() != "disable",
            log=(logtraffic in ("all", "utm")) if logtraffic else None,
            hit_count=_hit_count(entry),
            description=entry.get("comments") or entry.get("name") or "",
            interface=",".join(_names(entry.get("srcintf"))),
            zone_from=",".join(_names(entry.get("srcintf"))),
            zone_to=",".join(_names(entry.get("dstintf"))),
        ))
    return rules


def parse_addresses(payload) -> list:
    objects = []
    for entry in _results(payload):
        value = entry.get("subnet") or entry.get("fqdn") or \
            entry.get("start-ip") or ""
        if entry.get("start-ip") and entry.get("end-ip"):
            value = f"{entry['start-ip']}-{entry['end-ip']}"
        objects.append(_common.make_object(
            "address", entry.get("name") or "", value=str(value)))
    return objects


def parse_address_groups(payload) -> list:
    return [_common.make_object(
        "address-group", entry.get("name") or "",
        members=_names(entry.get("member")))
        for entry in _results(payload)]


def parse_vips(payload) -> list:
    """Virtual IPs are DNAT: external ip:port -> mapped ip:port."""
    nats = []
    for idx, entry in enumerate(_results(payload)):
        mapped = _names(entry.get("mappedip")) or \
            ([str(entry["mappedip"])] if entry.get("mappedip") else [])
        nats.append(_common.make_nat(
            VENDOR, idx, ref=entry.get("name") or "", kind="dnat",
            source="any",
            destination=str(entry.get("extip") or ""),
            translated=mapped,
            port=str(entry.get("mappedport") or entry.get("extport") or ""),
            enabled=str(entry.get("status") or "enable").lower() != "disable",
            interface=str(entry.get("extintf") or ""),
        ))
    return nats


def parse_central_snat(payload) -> list:
    nats = []
    for idx, entry in enumerate(_results(payload)):
        nats.append(_common.make_nat(
            VENDOR, idx,
            ref=entry.get("policyid") or entry.get("name") or "",
            kind="snat",
            source=_names(entry.get("src-addr")) or ["any"],
            destination=_names(entry.get("dst-addr")),
            translated=_names(entry.get("nat-ippool")),
            interface=",".join(_names(entry.get("srcintf"))),
        ))
    return nats


def _has_psk(obj) -> bool:
    if isinstance(obj, dict):
        return any(re.search(r"psk|pre[_-]?shared", str(k), re.I)
                   and v not in (None, "", False)
                   for k, v in obj.items()) or \
            any(_has_psk(v) for v in obj.values())
    if isinstance(obj, list):
        return any(_has_psk(v) for v in obj)
    return False


def parse_ipsec(payload) -> list:
    vpns = []
    for idx, entry in enumerate(_results(payload)):
        psk_set = _has_psk(entry)
        entry = _common.strip_secrets(entry)
        status = str(entry.get("status") or "").lower()
        if not status:
            proxies = entry.get("proxyid") or []
            states = [str(p.get("status") or "").lower()
                      for p in proxies if isinstance(p, dict)]
            status = "up" if "up" in states else \
                ("down" if states else "unknown")
        vpns.append(_common.make_vpn(
            VENDOR, idx, ref=entry.get("name") or "",
            name=entry.get("name") or "",
            peer=entry.get("rgwy") or entry.get("remote-gateway") or "",
            status=status,
            psk_set=True if psk_set else None))
    return vpns


def parse_interfaces(payload) -> list:
    interfaces = []
    for entry in _results(payload):
        interfaces.append({
            "name": str(entry.get("name") or ""),
            "ip": str(entry.get("ip") or ""),
            "alias": str(entry.get("alias") or ""),
            "status": str(entry.get("status") or ""),
            "type": str(entry.get("type") or ""),
        })
    return [i for i in interfaces if i["name"]]


def parse_zones(payload) -> list:
    zones = []
    for entry in _results(payload):
        zones.append({"name": str(entry.get("name") or ""),
                      "interfaces": _names(entry.get("interface"))})
    return [z for z in zones if z["name"]]


# -------------------------------------------------------------- SSH text parse

def parse_ssh_policy(text) -> list:
    """Best-effort parse of ``show firewall policy`` config blocks."""
    rules = []
    for block in re.finditer(
            r"edit\s+(\d+)\s*\n(.*?)(?:\n\s*next\b|\Z)", text or "", re.S):
        policy_id, body = block.group(1), block.group(2)
        fields = {}
        for line in body.splitlines():
            match = re.match(r'\s*set\s+([\w-]+)\s+(.*)$', line)
            if match:
                fields[match.group(1)] = re.findall(
                    r'"([^"]*)"|(\S+)', match.group(2))
        flat = {k: [a or b for a, b in v] for k, v in fields.items()}
        if not flat:
            continue
        logtraffic = (flat.get("logtraffic") or [""])[0].lower()
        rules.append(_common.make_rule(
            VENDOR, len(rules), ref=policy_id,
            name=(flat.get("name") or [""])[0],
            source=flat.get("srcaddr") or ["any"],
            destination=flat.get("dstaddr") or ["any"],
            service=flat.get("service") or [],
            action=(flat.get("action") or ["accept"])[0],
            enabled=(flat.get("status") or ["enable"])[0].lower() != "disable",
            log=(logtraffic in ("all", "utm")) if logtraffic else None,
            interface=",".join(flat.get("srcintf") or []),
            zone_from=",".join(flat.get("srcintf") or []),
            zone_to=",".join(flat.get("dstintf") or []),
        ))
    return rules


# ------------------------------------------------------------------ collect

def _username(cred: dict) -> str:
    ids = cred.get("identifiers") or {}
    return str(ids.get("ssh_username") or cred.get("username") or ids.get("username") or "")


def _ssh_fallback(result, cred, host, ssh_runner):
    ids = cred.get("identifiers") or {}
    password = ids.get("ssh_password") or cred.get("secret") or ""
    try:
        output = ssh_runner(host, _username(cred), password,
                            ["show firewall policy"])
    except Exception as exc:  # noqa: BLE001 -- no-raise contract
        result["notes"].append(
            _common.safe_error(exc, "FortiOS SSH fallback failed: "))
        return False
    if not isinstance(output, dict):
        return False
    rules = parse_ssh_policy(output.get("show firewall policy") or "")
    if not rules:
        return False
    result["rules"] = rules
    result["authenticated"] = True
    if not result["evidence"]:
        result["evidence"] = (
            f"FortiOS SSH show firewall policy: {len(rules)} rules")
    return True


def collect(cred, host, timeout=10, transport=None, ssh_runner=None) -> dict:
    result = _common.empty_result()
    cred = cred or {}
    headers = {"Authorization": f"Bearer {cred.get('secret') or ''}"}
    client = _common.http_client(
        _common.base_url_for(cred, host), timeout=timeout,
        transport=transport, headers=headers)
    try:
        def get_json(path, label, optional=False, quiet=False):
            try:
                resp = client.get(path)
            except Exception as exc:  # noqa: BLE001
                if not optional and not quiet:
                    result["notes"].append(_common.safe_error(
                        exc, f"FortiOS {label} failed: "))
                return None, None
            if resp.status_code != 200:
                if not quiet and not (optional and resp.status_code == 404):
                    result["notes"].append(
                        f"FortiOS {label} not collected: "
                        f"HTTP {resp.status_code}")
                return None, resp.status_code
            try:
                return resp.json(), 200
            except Exception:  # noqa: BLE001
                result["notes"].append(
                    f"FortiOS {label} returned a non-JSON response")
                return None, 200

        status, code = get_json("/api/v2/monitor/system/status",
                                "system status", quiet=True)
        info = parse_status(status) if status is not None else {}
        if status is None or not info:
            if code in (401, 403):
                result["notes"].append(
                    "FortiOS authentication failed: "
                    f"HTTP {code} (check the API token)")
            elif code is None:
                result["notes"].append(
                    "FortiOS API unreachable: system status request failed")
            elif code != 200:
                result["notes"].append(
                    f"FortiOS system status failed: HTTP {code}")
            elif status is not None:
                result["notes"].append(
                    "FortiOS system status carried no model/version; "
                    "not fingerprinted as FortiGate")
            if ssh_runner is not None:
                _ssh_fallback(result, cred, host, ssh_runner)
            return result
        result["authenticated"] = True
        result["evidence"] = (
            "FortiOS system status: "
            + " ".join(x for x in (info.get("model"),
                                   info.get("version")) if x))

        payload, _ = get_json("/api/v2/cmdb/firewall/policy", "policies")
        if payload is not None:
            result["rules"] = parse_policies(payload)
        payload, _ = get_json("/api/v2/cmdb/firewall/address", "addresses")
        if payload is not None:
            result["objects"].extend(parse_addresses(payload))
        payload, _ = get_json("/api/v2/cmdb/firewall/addrgrp",
                              "address groups", optional=True)
        if payload is not None:
            result["objects"].extend(parse_address_groups(payload))
        payload, _ = get_json("/api/v2/cmdb/firewall/vip", "VIPs (DNAT)")
        if payload is not None:
            result["nats"].extend(parse_vips(payload))
        payload, _ = get_json("/api/v2/cmdb/firewall/central-snat-map",
                              "central SNAT", optional=True)
        if payload is not None:
            result["nats"].extend(parse_central_snat(payload))
        payload, _ = get_json("/api/v2/monitor/vpn/ipsec", "IPsec tunnels",
                              optional=True)
        if payload is not None:
            result["vpns"] = parse_ipsec(payload)
        payload, _ = get_json("/api/v2/cmdb/system/interface", "interfaces",
                              optional=True)
        if payload is not None:
            result["interfaces"] = parse_interfaces(payload)
        payload, _ = get_json("/api/v2/cmdb/system/zone", "zones",
                              optional=True)
        if payload is not None:
            result["zones"] = parse_zones(payload)
    except Exception as exc:  # noqa: BLE001 -- no exception escapes collect
        result["notes"].append(
            _common.safe_error(exc, "FortiOS collection failed: "))
    finally:
        try:
            client.close()
        except Exception:
            pass
    if not result["rules"] and ssh_runner is not None:
        _ssh_fallback(result, cred, host, ssh_runner)
    return result

"""Cisco Meraki MX collector (1.31.0, brief 3.10) — Dashboard API.

Reuses the proven config-drift Meraki client shape
(backend/app/services/config_drift/vendors/meraki.py): base
https://api.meraki.com/api/v1, auth header X-Cisco-Meraki-API-Key
(secret), per-network appliance endpoints, optional endpoints
tolerate 404. Cloud-only: no SSH fallback exists and none is
faked. The API key is never returned or logged.

Credential: secret = Dashboard API key (read-only);
identifiers = {organization_id|org_id, network_id|network_ids
(comma-separated)}; base_url may override the regional host.
"""
from __future__ import annotations

try:
    from . import _common
except ImportError:  # pragma: no cover
    from scanner.firewall_vendors import _common

VENDOR = "meraki"
DEFAULT_BASE = "https://api.meraki.com/api/v1"

FORBIDDEN_API_COMMANDS = (
    "create l3FirewallRule", "update l3FirewallRules",
    "delete l3FirewallRule", "update siteToSiteVpn",
    "create vlan", "update vlan", "delete vlan", "reboot device",
)
# Cloud API only — Meraki MX has no SSH collection path.
SSH_ALLOW_LIST = ()


def _rows(data, key="rules"):
    if isinstance(data, list):
        return [r for r in data if isinstance(r, dict)]
    if isinstance(data, dict) and isinstance(data.get(key), list):
        return [r for r in data[key] if isinstance(r, dict)]
    return []


def parse_l3_rules(data, network_id="", start=0) -> list:
    rules = []
    for i, row in enumerate(_rows(data)):
        rules.append(_common.make_rule(
            VENDOR, start + i,
            ref=row.get("id") or "",
            name=row.get("comment") or "",
            source=row.get("srcCidr") or "any",
            destination=row.get("destCidr") or "any",
            service="", port=row.get("destPort") or "",
            source_port=row.get("srcPort") or "",
            protocol=row.get("protocol") or "any",
            action=row.get("policy") or "allow",
            enabled=True,
            log=(_common.truthy(row.get("syslogEnabled"))
                 if "syslogEnabled" in row else None),
            description=row.get("comment") or "",
            interface=str(network_id or ""),
        ))
    return rules


def parse_l7_rules(data, network_id="", start=0) -> list:
    rules = []
    for i, row in enumerate(_rows(data)):
        value = row.get("value")
        dest = _common.join_values(value) or "any"
        rules.append(_common.make_rule(
            VENDOR, start + i,
            ref=row.get("id") or "",
            name=str(row.get("type") or "l7"),
            source="any", destination=dest,
            service=str(row.get("type") or "l7"),
            protocol="any", action=row.get("policy") or "deny",
            enabled=True, interface=str(network_id or ""),
            description=f"L7 {row.get('type') or ''}".strip(),
        ))
    return rules


def parse_nat_rules(kind, data, network_id="", start=0) -> list:
    """kind: oneToMany | oneToOne | portForwarding."""
    nats = []
    idx = start
    for row in _rows(data):
        if kind == "oneToMany":
            for pr in row.get("portRules") or [{}]:
                if not isinstance(pr, dict):
                    continue
                nats.append(_common.make_nat(
                    VENDOR, idx, kind="dnat",
                    source=_common.join_values(pr.get("allowedIps")) or "any",
                    destination=row.get("publicIp") or "",
                    translated=pr.get("lanIp") or "",
                    port=pr.get("publicPort") or "",
                    interface=str(network_id or "")))
                idx += 1
        elif kind == "oneToOne":
            nats.append(_common.make_nat(
                VENDOR, idx, ref=row.get("name") or "", kind="1to1",
                source=_common.join_values(row.get("allowedIps")) or "any",
                destination=row.get("publicIp") or "",
                translated=row.get("lanIp") or "",
                interface=str(network_id or "")))
            idx += 1
        else:  # portForwarding
            nats.append(_common.make_nat(
                VENDOR, idx, ref=row.get("name") or "", kind="dnat",
                source=_common.join_values(row.get("allowedIps")) or "any",
                destination=row.get("publicIp") or row.get("uplink") or "",
                translated=row.get("lanIp") or "",
                port=row.get("publicPort") or "",
                interface=str(network_id or "")))
            idx += 1
    return nats


def parse_site_to_site_vpn(data, network_id="", start=0) -> list:
    vpns = []
    if not isinstance(data, dict):
        return vpns
    mode = str(data.get("mode") or "none").lower()
    if mode == "none":
        return vpns
    hubs = data.get("hubs") or data.get("peers") or []
    for i, hub in enumerate(hubs):
        if not isinstance(hub, dict):
            continue
        peer = hub.get("hubId") or hub.get("peerId") or hub.get("name") or ""
        vpns.append(_common.make_vpn(
            VENDOR, start + i, ref=str(peer),
            name=f"site-to-site ({mode}) {peer}".strip(),
            kind="ipsec-sitetosite", peer=str(peer), status="unknown"))
    if not vpns:
        vpns.append(_common.make_vpn(
            VENDOR, start, name=f"site-to-site ({mode})",
            kind="ipsec-sitetosite", status="unknown"))
    return vpns


def parse_vlans(data, network_id="") -> list:
    out = []
    for row in _rows(data, "vlans"):
        out.append({"name": str(row.get("name") or row.get("id") or ""),
                    "vlan_id": row.get("id"),
                    "ip": str(row.get("applianceIp") or ""),
                    "subnet": str(row.get("subnet") or ""),
                    "network_id": str(network_id or ""),
                    "vendor": VENDOR})
    return out


def parse_devices(data, network_id="") -> list:
    """MX devices only; serial/MAC deliberately not carried."""
    out = []
    for row in _rows(data, "devices"):
        model = str(row.get("model") or "")
        if model and not model.upper().startswith("MX"):
            continue
        out.append({"name": str(row.get("name") or model or ""),
                    "model": model,
                    "ip": str(row.get("lanIp") or ""),
                    "network_id": str(network_id or ""),
                    "vendor": VENDOR})
    return out


def _network_ids(cred, ids):
    raw = (ids.get("network_ids") or ids.get("network_id")
           or cred.get("network_id") or "")
    if isinstance(raw, (list, tuple)):
        return [str(x).strip() for x in raw if str(x).strip()]
    return [x.strip() for x in str(raw).split(",") if x.strip()]


def collect(cred, host, timeout=10, transport=None, ssh_runner=None) -> dict:
    result = _common.empty_result()
    cred = cred or {}
    ids = cred.get("identifiers") or {}
    secret = str(cred.get("secret") or "")
    org_id = str(ids.get("organization_id") or ids.get("org_id")
                 or ids.get("organizationId") or "")
    networks = _network_ids(cred, ids)
    if not secret or (not networks and not org_id):
        result["notes"].append(
            "not collected — Meraki Dashboard API key and "
            "organisation/network needed")
        return result
    base = str(cred.get("base_url") or ids.get("base_url")
               or DEFAULT_BASE).rstrip("/")

    client = _common.http_client(
        base, timeout=timeout, transport=transport,
        headers={"X-Cisco-Meraki-API-Key": secret,
                 "Accept": "application/json"})
    auth_failed = False

    def get(path, label, optional=False):
        nonlocal auth_failed
        try:
            resp = client.get(path)
        except Exception as exc:  # noqa: BLE001 - never-raise contract
            result["notes"].append(_common.safe_error(
                exc, f"Meraki {label} failed: "))
            return None
        if resp.status_code == 200:
            result["authenticated"] = True
            try:
                return resp.json()
            except (ValueError, TypeError):
                result["notes"].append(f"Meraki {label} returned non-JSON data")
                return None
        if resp.status_code in (401, 403):
            auth_failed = True
            result["notes"].append(
                f"Meraki auth failed: HTTP {resp.status_code} "
                "(check the Dashboard API key)")
        elif resp.status_code == 429:
            result["notes"].append(
                f"Meraki {label} not collected: HTTP 429 rate limited")
        elif resp.status_code == 404 and optional:
            pass  # feature not present on this network
        else:
            result["notes"].append(
                f"Meraki {label} not collected: HTTP {resp.status_code}")
        return None

    try:
        if not networks:
            listed = get(f"/organizations/{org_id}/networks",
                         "networks")
            for net in _rows(listed, "networks"):
                types = net.get("productTypes") or []
                if types and "appliance" not in types:
                    continue
                if net.get("id"):
                    networks.append(str(net["id"]))
            if not networks and not auth_failed:
                result["notes"].append(
                    "Meraki: no appliance networks visible to this key/org")
        for net_id in networks:
            if auth_failed:
                break
            prefix = f"/networks/{net_id}/appliance"
            l3 = get(f"{prefix}/firewall/l3FirewallRules",
                     f"l3 rules {net_id}")
            result["rules"].extend(parse_l3_rules(
                l3, net_id, start=len(result["rules"])))
            l7 = get(f"{prefix}/firewall/l7FirewallRules",
                     f"l7 rules {net_id}", optional=True)
            result["rules"].extend(parse_l7_rules(
                l7, net_id, start=len(result["rules"])))
            for kind, path in (
                    ("oneToMany", "oneToManyNatRules"),
                    ("oneToOne", "oneToOneNatRules"),
                    ("portForwarding", "portForwardingRules")):
                data = get(f"{prefix}/firewall/{path}",
                           f"{path} {net_id}", optional=True)
                result["nats"].extend(parse_nat_rules(
                    kind, data, net_id, start=len(result["nats"])))
            vpn = get(f"{prefix}/vpn/siteToSiteVpn",
                      f"site-to-site VPN {net_id}", optional=True)
            result["vpns"].extend(parse_site_to_site_vpn(
                vpn, net_id, start=len(result["vpns"])))
            vlans = get(f"{prefix}/vlans", f"VLANs {net_id}", optional=True)
            result["interfaces"].extend(parse_vlans(vlans, net_id))
            devices = get(f"/networks/{net_id}/devices",
                          f"devices {net_id}", optional=True)
            for dev in parse_devices(devices, net_id):
                result["interfaces"].append(dev)
    finally:
        try:
            client.close()
        except Exception:
            pass

    if result["authenticated"]:
        result["evidence"] = (
            "Meraki Dashboard API authenticated "
            f"({len(networks)} network(s) read)")
    return result

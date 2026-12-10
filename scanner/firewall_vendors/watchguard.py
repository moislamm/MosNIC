"""WatchGuard Firebox collector (1.31.0, brief 3.9) — cloud-only.

The Firebox Management API is a WatchGuard Cloud API, not an
on-box API: a locally-managed Firebox has no Management API and
this module says so plainly instead of inventing rules. (The
config-drift WatchGuard client is SSH section-based; that shape
does not carry firewall policies, so the firewall engine uses
the cloud API per the brief — one client used twice does not
apply where the transports genuinely differ.)

Credential: username = Access ID, secret = read-only password,
identifiers = {account_id, api_key, base_url} where base_url is
the account's regional API host and api_key is an identifier,
never the secret.

ASSUMPTION (documented, harness-defined): OAuth token exchange is
POST {base}/oauth/token, form grant_type=client_credentials,
HTTP Basic access_id:password, returning JSON access_token.
Later GETs carry Authorization: Bearer plus WatchGuard-API-Key.
Confirm against the account's API docs when Mo supplies one.
Tokens/secrets are never returned or logged; a BOVPN pre-shared
key becomes psk_set only.
"""
from __future__ import annotations

try:
    from . import _common
except ImportError:  # pragma: no cover
    from scanner.firewall_vendors import _common

VENDOR = "watchguard"

FORBIDDEN_API_COMMANDS = (
    "create policy", "update policy", "delete policy",
    "create bovpn tunnel", "update bovpn tunnel", "delete bovpn tunnel",
    "deploy", "apply", "POST /rest/firebox/management/v1/configuration",
)
# Cloud API only — no SSH collection in this module.
SSH_ALLOW_LIST = ()

_NOT_COLLECTED = ("not collected — WatchGuard Cloud API details needed; "
                  "locally-managed Firebox has no Management API")


def _rows(data, *keys):
    if isinstance(data, list):
        return [r for r in data if isinstance(r, dict)]
    if isinstance(data, dict):
        for key in keys:
            if isinstance(data.get(key), list):
                return [r for r in data[key] if isinstance(r, dict)]
    return []


def _aliases(row, *keys) -> str:
    for key in keys:
        value = row.get(key)
        if value:
            if isinstance(value, dict):
                inner = (value.get("aliases") or value.get("alias")
                         or value.get("names") or value.get("name"))
                got = _common.join_values(inner)
            else:
                got = _common.join_values(value)
            if got:
                return got
    return ""


def parse_policies(data) -> list:
    """Best-effort over the nested policy shapes WatchGuard returns."""
    rules = []
    for idx, row in enumerate(_rows(data, "policies", "firewallPolicies",
                                    "items", "data")):
        source = _aliases(row, "fromAliases", "from", "sourceAliases",
                          "source", "sources") or "any"
        dest = _aliases(row, "toAliases", "to", "destinationAliases",
                        "destination", "destinations") or "any"
        service = _aliases(row, "services", "service", "policyType",
                           "type", "ports")
        action = row.get("action") or row.get("disposition") or "allow"
        enabled = row.get("enabled", row.get("enable", True))
        logging = row.get("logging", row.get("logEnabled", row.get("log")))
        rules.append(_common.make_rule(
            VENDOR, idx,
            ref=row.get("id") or row.get("policyId") or row.get("name") or "",
            name=row.get("name") or "",
            source=source, destination=dest, service=service,
            protocol=row.get("protocol") or "any",
            action=action,
            enabled=_common.truthy(enabled, True),
            log=_common.truthy(logging) if logging is not None else None,
            description=row.get("description") or row.get("comment") or "",
        ))
    return rules


def parse_bovpn_tunnels(data) -> list:
    vpns = []
    for idx, row in enumerate(_rows(data, "tunnels", "bovpnTunnels",
                                    "items", "data")):
        peer = (row.get("remoteGateway") or row.get("peer")
                or row.get("remoteId") or row.get("gateway") or "")
        if isinstance(peer, dict):
            peer = peer.get("address") or peer.get("name") or ""
        psk = None
        for key in ("preSharedKey", "presharedKey", "psk", "sharedSecret"):
            if key in row:
                psk = bool(row[key])
                break
        vpns.append(_common.make_vpn(
            VENDOR, idx,
            ref=row.get("id") or row.get("name") or "",
            name=row.get("name") or "",
            kind="ipsec-bovpn", peer=peer,
            status=row.get("status") or row.get("state") or "unknown",
            psk_set=psk))
    return vpns


def parse_devices(data) -> list:
    """Device inventory -> interface-shaped rows (name/model/status).

    Serial numbers are deliberately not carried.
    """
    out = []
    for row in _rows(data, "devices", "items", "data"):
        name = row.get("name") or row.get("deviceName") or row.get("model")
        if name:
            out.append({"name": str(name),
                        "model": str(row.get("model") or ""),
                        "status": str(row.get("status")
                                      or row.get("connectionStatus") or ""),
                        "vendor": VENDOR})
    return out


def collect(cred, host, timeout=10, transport=None, ssh_runner=None) -> dict:
    result = _common.empty_result()
    cred = cred or {}
    ids = cred.get("identifiers") or {}
    access_id = str(cred.get("username") or ids.get("access_id")
                    or ids.get("username") or "")
    secret = str(cred.get("secret") or "")
    account_id = str(ids.get("account_id") or ids.get("accountId") or "")
    api_key = str(ids.get("api_key") or ids.get("apiKey") or "")
    base = str(cred.get("base_url") or ids.get("base_url") or "").rstrip("/")
    if not account_id or not api_key or not base or not access_id or not secret:
        result["notes"].append(_NOT_COLLECTED)
        return result

    client = _common.http_client(base, timeout=timeout, transport=transport,
                                 auth=(access_id, secret))
    try:
        try:
            resp = client.post("/oauth/token",
                               data={"grant_type": "client_credentials"})
        except Exception as exc:  # noqa: BLE001 - never-raise contract
            result["notes"].append(_common.safe_error(
                exc, "WatchGuard Cloud unreachable: "))
            return result
        if resp.status_code in (401, 403):
            result["notes"].append(
                f"WatchGuard Cloud auth failed: HTTP {resp.status_code} "
                "(check the Access ID and read-only password)")
            return result
        if resp.status_code != 200:
            result["notes"].append(
                f"WatchGuard Cloud auth failed: HTTP {resp.status_code}")
            return result
        token = ""
        try:
            body = resp.json()
            if isinstance(body, dict):
                token = str(body.get("access_token") or body.get("token") or "")
        except (ValueError, TypeError):
            token = ""
        if not token:
            result["notes"].append(
                "WatchGuard Cloud auth succeeded but returned no access token")
            return result
        result["authenticated"] = True
        client.close()
        client = _common.http_client(
            base, timeout=timeout, transport=transport,
            headers={"Authorization": f"Bearer {token}",
                     "WatchGuard-API-Key": api_key})

        paths = (
            ("devices",
             f"/rest/firebox/management/v1/info/{account_id}/devices"),
            ("policies",
             f"/rest/firebox/management/v1/configuration/{account_id}"
             "/firewall/policies"),
            ("bovpn",
             f"/rest/firebox/management/v1/configuration/{account_id}"
             "/bovpn/ipsec/tunnels"),
        )
        payloads = {}
        for name, path in paths:
            try:
                got = client.get(path)
            except Exception as exc:  # noqa: BLE001
                result["notes"].append(_common.safe_error(
                    exc, f"WatchGuard {name} failed: "))
                continue
            if got.status_code != 200:
                result["notes"].append(
                    f"WatchGuard {name} not collected: HTTP {got.status_code}")
                continue
            try:
                payloads[name] = got.json()
            except (ValueError, TypeError):
                result["notes"].append(
                    f"WatchGuard {name} returned non-JSON data")
    finally:
        try:
            client.close()
        except Exception:
            pass

    result["rules"] = parse_policies(payloads.get("policies"))
    result["vpns"] = parse_bovpn_tunnels(payloads.get("bovpn"))
    result["interfaces"] = parse_devices(payloads.get("devices"))
    evidence = "WatchGuard Cloud API authenticated (OAuth token 200)"
    if result["interfaces"]:
        models = sorted({d["model"] for d in result["interfaces"] if d["model"]})
        evidence += f"; {len(result['interfaces'])} Firebox device(s)"
        if models:
            evidence += f" ({', '.join(models)})"
    result["evidence"] = evidence
    return result

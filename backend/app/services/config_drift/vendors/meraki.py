"""Meraki MX / MR collector (brief §3.2/§3.4/§3.5) — Dashboard
API v1, plain httpx, NO Meraki SDK.

Base URL is fixed (``https://api.meraki.com/api/v1``) — the device
record's IP is irrelevant for a cloud-managed device; the API key
is the identity. Auth is the ``X-Cisco-Meraki-API-Key`` header.
Every org and every network visible to the key is collected into
ONE canonical JSON blob (``source_scope`` lists org/network), so a
key that sees a new network shows it as drift, not silence.

Rate limits (Cisco's own docs): 10 req/s per org steady-state
(burst +10 in the first second), 100 req/s per source IP, 429
with a ``Retry-After`` header. This collector paces itself at
~5 req/s (well under the limit) and, on a 429, honours
``Retry-After`` (capped at 60 s) or backs off exponentially
1/2/4/8/16 s, max 5 retries per request — then the collection
fails for the night (a CollectError, which the orchestrator
records as a low-severity collection-failure finding).

Per-network endpoints are collected by product type. Endpoints
marked optional (a network may not have that feature) use the
404-tolerant fetch: a 404 skips the endpoint with a note, it
does not fail the collection. 401/403/5xx fail it.
"""
from __future__ import annotations

from ..collectors import CollectError, CollectResult, register_collector
from ._base import ApiCollector, _Deadline, canonical_json_str

_MERAKI_BASE = "https://api.meraki.com/api/v1"
_PACE_SECONDS = 0.2
_MAX_RETRIES = 5
_BACKOFF_SECONDS = (1, 2, 4, 8, 16)
_RETRY_AFTER_CAP = 60


class MerakiCollector(ApiCollector):
    family = "meraki"
    label = "Meraki (MX / MR / MS)"
    transport = "api"
    verify_tls = True
    default_port = 443

    def _request(self, client, path: str, what: str):
        """One GET with pacing + 429 handling. Returns
        (resp_or_None, error_or_None)."""
        self._sleep(_PACE_SECONDS)
        attempts = 0
        while True:
            try:
                resp = client.get(path)
            except Exception as exc:  # noqa: BLE001 — no-raise contract
                return None, self._http_error_reason(exc, what)
            if resp.status_code == 429 and attempts < _MAX_RETRIES:
                attempts += 1
                retry_after = None
                try:
                    retry_after = int(resp.headers.get("Retry-After") or 0)
                except (TypeError, ValueError):
                    retry_after = None
                if retry_after:
                    wait = min(retry_after, _RETRY_AFTER_CAP)
                else:
                    wait = _BACKOFF_SECONDS[min(attempts - 1,
                                                len(_BACKOFF_SECONDS) - 1)]
                self._sleep(wait)
                continue
            return resp, None

    def _get(self, client, path: str, what: str, optional: bool = False):
        """GET + parse JSON under the rate-limit wrapper. Returns
        (obj_or_None, error_or_None); optional 404s return
        (None, None)."""
        resp, err = self._request(client, path, what)
        if err:
            return None, err
        if resp.status_code == 404 and optional:
            return None, None
        if resp.status_code in (401, 403):
            return None, (f"{what} failed: HTTP {resp.status_code} "
                          "(check the API key)")
        if resp.status_code == 429:
            return None, f"{what} failed: rate limited after {_MAX_RETRIES} retries"
        if resp.status_code != 200:
            return None, f"{what} failed: HTTP {resp.status_code}"
        try:
            return resp.json(), None
        except (ValueError, TypeError):
            return None, f"{what} returned non-JSON data"

    def collect(self, device, credential: dict, timeout: int = 30):
        deadline = _Deadline(timeout)
        headers = {"X-Cisco-Meraki-API-Key": credential.get("secret") or "",
                   "Content-Type": "application/json",
                   "Accept": "application/json"}
        client = self._client(_MERAKI_BASE, headers=headers, timeout=timeout)
        try:
            orgs, err = self._get(client, "/organizations", "Meraki organizations")
            if err:
                return CollectError(reason=err)
            if not isinstance(orgs, list):
                return CollectError(
                    reason="Meraki organizations returned an unexpected shape")
            # A scope that is a bare org id limits the collection
            # to that org (Mo can scope a key down in Settings).
            scope = (credential.get("scope") or "").strip()
            if scope.isdigit():
                orgs = [o for o in orgs if str(o.get("id")) == scope]
            blob: dict = {"organizations": [], "networks": []}
            for org in orgs:
                org_id = org.get("id")
                if org_id is None:
                    continue
                blob["organizations"].append(org)
                if deadline.expired():
                    return CollectError(
                        reason="Meraki collection timed out listing networks")
                networks, err = self._get(
                    client, f"/organizations/{org_id}/networks",
                    f"Meraki networks for org {org_id}")
                if err:
                    return CollectError(reason=err)
                for network in networks or []:
                    if deadline.expired():
                        return CollectError(
                            reason="Meraki collection timed out collecting networks")
                    net_blob = self._collect_network(client, network, deadline)
                    if isinstance(net_blob, CollectError):
                        return net_blob
                    blob["networks"].append(net_blob)
            return CollectResult(raw=canonical_json_str(blob))
        finally:
            try:
                client.close()
            except Exception:
                pass

    def _collect_network(self, client, network: dict, deadline: _Deadline):
        net_id = network.get("id")
        out = {"network": network, "appliance": {}, "switch": {},
               "wireless": {}, "devices": None, "notes": []}
        product_types = set(network.get("productTypes") or [])
        # Appliance (MX).
        if "appliance" in product_types:
            for name, path in (
                    ("l3_firewall_rules",
                     f"/networks/{net_id}/appliance/firewall/l3FirewallRules"),
                    ("l7_firewall_rules",
                     f"/networks/{net_id}/appliance/firewall/l7FirewallRules"),
                    ("settings", f"/networks/{net_id}/appliance/settings"),
                    ("vlans", f"/networks/{net_id}/appliance/vlans"),
                    ("site_to_site_vpn",
                     f"/networks/{net_id}/appliance/vpn/siteToSiteVpn")):
                data, err = self._get(client, path,
                                      f"Meraki appliance {name}", optional=True)
                if err:
                    return CollectError(reason=err)
                if data is None:
                    out["notes"].append(f"appliance {name}: not present (404)")
                else:
                    out["appliance"][name] = data
        # Switch (MS).
        if "switch" in product_types:
            for name, path in (
                    ("ports", f"/networks/{net_id}/switch/ports"),
                    ("port_schedules", f"/networks/{net_id}/switch/portSchedules"),
                    ("settings", f"/networks/{net_id}/switch/settings"),
                    ("vlans", f"/networks/{net_id}/switch/vlans")):
                data, err = self._get(client, path,
                                      f"Meraki switch {name}", optional=True)
                if err:
                    return CollectError(reason=err)
                if data is None:
                    out["notes"].append(f"switch {name}: not present (404)")
                else:
                    out["switch"][name] = data
        # Wireless (MR).
        if "wireless" in product_types:
            for name, path in (
                    ("ssids", f"/networks/{net_id}/wireless/ssids"),
                    ("rf_profiles", f"/networks/{net_id}/wireless/rfProfiles"),
                    ("settings", f"/networks/{net_id}/wireless/settings")):
                data, err = self._get(client, path,
                                      f"Meraki wireless {name}", optional=True)
                if err:
                    return CollectError(reason=err)
                if data is None:
                    out["notes"].append(f"wireless {name}: not present (404)")
                else:
                    out["wireless"][name] = data
        devices, err = self._get(client, f"/networks/{net_id}/devices",
                                 "Meraki devices", optional=True)
        if err:
            return CollectError(reason=err)
        out["devices"] = devices
        return out


register_collector(MerakiCollector())

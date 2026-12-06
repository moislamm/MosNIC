"""Ruckus SmartZone collector (brief §3.4) — controller API.

Flow (SmartZone Public API v9_1):
``POST /wsg/api/public/v9_1/session`` with
``{username, password}`` → a session token (read from the
response JSON ``token`` field, falling back to a ``token``
response header); every call carries
``Authorization: Session <token>``. Endpoints: ``GET /domains``,
``GET /rkszones``, then per zone ``GET /rkszones/{zoneId}/wlans``.
No logout call is made — the session expires server-side, and
this package never sends a non-read verb.

Ruckus Unleashed is NOT built in v1 (recorded gap): its API is
unpublished and reverse-engineered only — there is no vendor
documentation to build against, and the brief's "same API" claim
does not hold for Unleashed. A SmartZone-only collector is what
ships.
"""
from __future__ import annotations

from ..collectors import CollectError, CollectResult, register_collector
from ._base import ApiCollector, base_url_for, canonical_json_str


class RuckusCollector(ApiCollector):
    family = "ruckus"
    label = "Ruckus SmartZone"
    default_port = 443

    def collect(self, device, credential: dict, timeout: int = 30):
        base_url = base_url_for(device, credential, self.default_port)
        client = self._client(base_url, headers={}, timeout=timeout)
        try:
            login, err = self._post_json(
                client, "/wsg/api/public/v9_1/session",
                {"username": credential.get("username") or "",
                 "password": credential.get("secret") or ""},
                "Ruckus session")
            if err:
                return CollectError(reason=err)
            token = (login or {}).get("token")
            if not token:
                return CollectError(
                    reason="Ruckus session returned no token")
            headers = {"Authorization": f"Session {token}"}
            try:
                client.close()
            except Exception:
                pass
            client = self._client(base_url, headers=headers, timeout=timeout)
            domains, err = self._get_json(
                client, "/wsg/api/public/v9_1/domains", "Ruckus domains")
            if err:
                return CollectError(reason=err)
            zones, err = self._get_json(
                client, "/wsg/api/public/v9_1/rkszones", "Ruckus zones")
            if err:
                return CollectError(reason=err)
            blob: dict = {"domains": domains, "zones": []}
            zone_list = zones if isinstance(zones, list) else (
                (zones or {}).get("list") or [])
            for zone in zone_list:
                zone_id = (zone or {}).get("id")
                entry = {"zone": zone, "wlans": None}
                if zone_id:
                    wlans, err = self._get_json_optional(
                        client,
                        f"/wsg/api/public/v9_1/rkszones/{zone_id}/wlans",
                        "Ruckus zone wlans")
                    if err:
                        return CollectError(reason=err)
                    entry["wlans"] = wlans
                blob["zones"].append(entry)
            return CollectResult(raw=canonical_json_str(blob))
        finally:
            try:
                client.close()
            except Exception:
                pass


register_collector(RuckusCollector())

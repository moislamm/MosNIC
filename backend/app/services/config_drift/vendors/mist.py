"""Juniper Mist collector (brief §3.6) — cloud-managed, API only.

Base URL is regional (``https://api.mist.com`` is the US default;
``api.gc1.mist.com``, ``api.eu.mist.com``, ``api.ac5.mist.com``
are the other regions) — the credential scope may hold a region
host or a full base URL. Auth is ``Authorization: Token <token>``
(Basic auth was deprecated in September 2026). Endpoints:
``GET /api/v1/self`` (the orgs the key sees), then per org
``/api/v1/orgs/{org_id}/sites``, then per site
``/api/v1/sites/{site_id}/wlans`` and ``/api/v1/sites/{site_id}/devices``.
~5000 calls/hr per key — this collector makes a handful.
"""
from __future__ import annotations

from ..collectors import CollectError, CollectResult, register_collector
from ._base import ApiCollector, canonical_json_str

_DEFAULT_BASE = "https://api.mist.com"


class MistCollector(ApiCollector):
    family = "mist"
    label = "Juniper Mist"
    transport = "api"
    verify_tls = True
    default_port = 443

    def collect(self, device, credential: dict, timeout: int = 30):
        scope = (credential.get("scope") or "").strip()
        if scope.startswith("https://"):
            base_url = scope.rstrip("/")
        elif scope:
            base_url = f"https://{scope.rstrip('/')}"
        else:
            base_url = _DEFAULT_BASE
        headers = {"Authorization": f"Token {credential.get('secret') or ''}"}
        client = self._client(base_url, headers=headers, timeout=timeout)
        try:
            self_data, err = self._get_json(client, "/api/v1/self", "Mist self")
            if err:
                return CollectError(reason=err)
            orgs = []
            if isinstance(self_data, dict):
                orgs = self_data.get("privileges") or []
            blob: dict = {"orgs": []}
            for priv in orgs:
                org_id = (priv or {}).get("org_id")
                if not org_id:
                    continue
                entry = {"org_id": org_id, "sites": []}
                sites, err = self._get_json(
                    client, f"/api/v1/orgs/{org_id}/sites",
                    f"Mist sites for org {org_id}")
                if err:
                    return CollectError(reason=err)
                for site in sites or []:
                    site_id = site.get("id")
                    site_entry = {"site": site, "wlans": None, "devices": None}
                    if site_id:
                        wlans, err = self._get_json_optional(
                            client, f"/api/v1/sites/{site_id}/wlans",
                            "Mist wlans")
                        if err:
                            return CollectError(reason=err)
                        site_entry["wlans"] = wlans
                        devices, err = self._get_json_optional(
                            client, f"/api/v1/sites/{site_id}/devices",
                            "Mist devices")
                        if err:
                            return CollectError(reason=err)
                        site_entry["devices"] = devices
                    entry["sites"].append(site_entry)
                blob["orgs"].append(entry)
            return CollectResult(raw=canonical_json_str(blob))
        finally:
            try:
                client.close()
            except Exception:
                pass


register_collector(MistCollector())

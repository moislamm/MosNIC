"""TP-Link Omada controller collector (brief §3.4) — Open API
v5.9+ / 6.4+.

Flow: ``GET /api/info`` → ``omadacId``; then
``POST /openapi/authorize/token?grant_type=client_credentials``
with JSON ``{omadacId, client_id, client_secret}`` → an
``accessToken`` (2 h). Every call carries
``Authorization: AccessToken=<token>`` (NOT Bearer — Omada's own
scheme). Endpoints are
``/openapi/v1/{omadacId}/sites/{siteId}/...``: sites, then per
site devices / wlans / networks. Rate limit 10 req/s — this
collector makes at most a handful of calls per site.

Two credential shapes: ``api_key_secret`` (client_id +
client_secret → the authorize call) and ``api_key`` (the secret
IS an API key, used directly as the AccessToken — no authorize
call). Per-device port-level detail is NOT collected (the brief
notes it as uncertain; the device list is the v1 scope).
"""
from __future__ import annotations

from ..collectors import CollectError, CollectResult, register_collector
from ._base import ApiCollector, base_url_for, canonical_json_str


class OmadaCollector(ApiCollector):
    family = "omada"
    label = "TP-Link Omada"
    default_port = 8043

    def collect(self, device, credential: dict, timeout: int = 30):
        base_url = base_url_for(device, credential, self.default_port)
        client = self._client(base_url, headers={}, timeout=timeout)
        try:
            info, err = self._get_json(client, "/api/info", "Omada controller info")
            if err:
                return CollectError(reason=err)
            omadac_id = ((info or {}).get("result") or {}).get("omadacId")
            if not omadac_id:
                return CollectError(
                    reason="Omada /api/info returned no omadacId")
            kind = (credential.get("kind") or "").lower()
            if kind == "api_key":
                # API Key mode: the key itself IS the AccessToken.
                token = credential.get("secret") or ""
            else:
                token_data, err = self._post_json(
                    client,
                    "/openapi/authorize/token?grant_type=client_credentials",
                    {"omadacId": omadac_id,
                     "client_id": credential.get("username") or "",
                     "client_secret": credential.get("secret") or ""},
                    "Omada token authorize")
                if err:
                    return CollectError(reason=err)
                token = ((token_data or {}).get("result") or {}).get("accessToken")
                if not token:
                    return CollectError(
                        reason="Omada authorize returned no accessToken")
            headers = {"Authorization": f"AccessToken={token}"}
            try:
                client.close()
            except Exception:
                pass
            client = self._client(base_url, headers=headers, timeout=timeout)
            sites, err = self._get_json(
                client, f"/openapi/v1/{omadac_id}/sites", "Omada sites")
            if err:
                return CollectError(reason=err)
            blob: dict = {"sites": []}
            for site in (sites or {}).get("result") or []:
                site_id = site.get("siteId") or site.get("key")
                entry = {"site": site, "devices": None, "wlans": None,
                         "networks": None}
                if site_id:
                    for name, path in (
                            ("devices", f"/openapi/v1/{omadac_id}/sites/{site_id}/devices"),
                            ("wlans", f"/openapi/v1/{omadac_id}/sites/{site_id}/wlans"),
                            ("networks", f"/openapi/v1/{omadac_id}/sites/{site_id}/networks")):
                        data, err = self._get_json_optional(
                            client, path, f"Omada {name}")
                        if err:
                            return CollectError(reason=err)
                        entry[name] = (data or {}).get("result", data)
                blob["sites"].append(entry)
            return CollectResult(raw=canonical_json_str(blob))
        finally:
            try:
                client.close()
            except Exception:
                pass


register_collector(OmadaCollector())

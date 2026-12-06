"""HPE Aruba Central collector (brief §3.4/§3.6) — cloud-managed.

Flow: OAuth2 client-credentials ``POST /oauth2/token``
(grant_type=client_credentials, client_id + client_secret) →
``access_token``; every call carries ``Authorization: Bearer``.
Base URL is regional (e.g. ``https://app.arubacentral.com``) —
the credential scope may hold a regional base URL, otherwise the
US-1 default. Endpoints: ``/central/v2/sites``,
``/monitoring/v1/switches``, ``/monitoring/v1/gateways``,
``/monitoring/v2/aps``, and the per-device CLI config
``GET /configuration/v1/devices/{serial}/configuration`` for
each switch/gateway (bounded by the per-device deadline — a
truncation is recorded in the blob, never silently dropped).
"""
from __future__ import annotations

from ..collectors import CollectError, CollectResult, register_collector
from ._base import ApiCollector, _Deadline, canonical_json_str

_DEFAULT_BASE = "https://app.arubacentral.com"


class ArubaCentralCollector(ApiCollector):
    family = "aruba_central"
    label = "HPE Aruba Central"
    transport = "api"
    verify_tls = True
    default_port = 443

    def collect(self, device, credential: dict, timeout: int = 30):
        deadline = _Deadline(timeout)
        scope = (credential.get("scope") or "").strip()
        base_url = (scope if scope.startswith("https://") else _DEFAULT_BASE)
        client = self._client(base_url, headers={}, timeout=timeout)
        try:
            token_data, err = self._post_json(
                client, "/oauth2/token",
                {"grant_type": "client_credentials",
                 "client_id": credential.get("username") or "",
                 "client_secret": credential.get("secret") or ""},
                "Aruba Central token")
            if err:
                return CollectError(reason=err)
            token = (token_data or {}).get("access_token")
            if not token:
                return CollectError(
                    reason="Aruba Central token endpoint returned no access_token")
            headers = {"Authorization": f"Bearer {token}"}
            try:
                client.close()
            except Exception:
                pass
            client = self._client(base_url, headers=headers, timeout=timeout)
            blob: dict = {"sites": None, "switches": None, "gateways": None,
                          "aps": None, "device_configs": {},
                          "config_collection_truncated": False}
            for name, path in (
                    ("sites", "/central/v2/sites"),
                    ("switches", "/monitoring/v1/switches"),
                    ("gateways", "/monitoring/v1/gateways"),
                    ("aps", "/monitoring/v2/aps")):
                data, err = self._get_json_optional(client, path, f"Aruba Central {name}")
                if err:
                    return CollectError(reason=err)
                blob[name] = data
            serials = []
            for key in ("switches", "gateways"):
                items = blob.get(key) or {}
                if isinstance(items, dict):
                    items = items.get("switches") or items.get("gateways") or []
                for item in items or []:
                    if isinstance(item, dict) and item.get("serial"):
                        serials.append(item["serial"])
            for serial in serials:
                if deadline.expired():
                    blob["config_collection_truncated"] = True
                    break
                text, err = self._get_text(
                    client, f"/configuration/v1/devices/{serial}/configuration",
                    f"Aruba Central device config {serial}")
                if err:
                    return CollectError(reason=err)
                blob["device_configs"][serial] = text
            return CollectResult(raw=canonical_json_str(blob))
        finally:
            try:
                client.close()
            except Exception:
                pass


register_collector(ArubaCentralCollector())

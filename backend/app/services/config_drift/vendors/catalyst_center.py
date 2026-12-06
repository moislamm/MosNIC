"""Cisco Catalyst Center (DNAC) collector (brief §3.4/§3.6) —
on-prem controller API.

Flow: ``POST /dna/system/api/v1/auth/token`` with HTTP Basic
auth (username + password) → ``{"Token": ...}`` (1 h); every call
carries ``X-Auth-Token``. Endpoints: ``/dna/intent/api/v2/site``,
``/dna/intent/api/v1/network-device``, and the per-device config
``GET /dna/intent/api/v1/network-device/{device_id}/config``
(bounded by the per-device deadline — a truncation is recorded
in the blob, never silently dropped).

Wireless SSIDs / RF profiles are NOT collected in v1: no
verified intent-API path for them was found (the wireless
endpoints live under a different, version-dependent API family),
and guessing a path would produce silent gaps. Recorded as a
gap for the verification phase.
"""
from __future__ import annotations

import base64

from ..collectors import CollectError, CollectResult, register_collector
from ._base import ApiCollector, _Deadline, base_url_for, canonical_json_str


class CatalystCenterCollector(ApiCollector):
    family = "catalyst_center"
    label = "Cisco Catalyst Center"
    default_port = 443

    def collect(self, device, credential: dict, timeout: int = 30):
        deadline = _Deadline(timeout)
        base_url = base_url_for(device, credential, self.default_port)
        basic = base64.b64encode(
            f"{credential.get('username') or ''}:"
            f"{credential.get('secret') or ''}".encode()).decode()
        client = self._client(base_url,
                              headers={"Authorization": f"Basic {basic}"},
                              timeout=timeout)
        try:
            token_data, err = self._post_json(
                client, "/dna/system/api/v1/auth/token", {},
                "Catalyst Center auth token")
            if err:
                return CollectError(reason=err)
            token = (token_data or {}).get("Token")
            if not token:
                return CollectError(
                    reason="Catalyst Center auth returned no Token")
            headers = {"X-Auth-Token": token}
            try:
                client.close()
            except Exception:
                pass
            client = self._client(base_url, headers=headers, timeout=timeout)
            sites, err = self._get_json(
                client, "/dna/intent/api/v2/site", "Catalyst Center sites")
            if err:
                return CollectError(reason=err)
            devices, err = self._get_json(
                client, "/dna/intent/api/v1/network-device",
                "Catalyst Center network devices")
            if err:
                return CollectError(reason=err)
            blob: dict = {"sites": sites, "devices": devices,
                          "device_configs": {},
                          "config_collection_truncated": False}
            device_list = devices if isinstance(devices, list) else (
                (devices or {}).get("response") or [])
            for item in device_list:
                if deadline.expired():
                    blob["config_collection_truncated"] = True
                    break
                device_id = (item or {}).get("id")
                if not device_id:
                    continue
                config, err = self._get_json_optional(
                    client,
                    f"/dna/intent/api/v1/network-device/{device_id}/config",
                    f"Catalyst Center device config {device_id}")
                if err:
                    return CollectError(reason=err)
                if config is not None:
                    blob["device_configs"][device_id] = config
            return CollectResult(raw=canonical_json_str(blob))
        finally:
            try:
                client.close()
            except Exception:
                pass


register_collector(CatalystCenterCollector())

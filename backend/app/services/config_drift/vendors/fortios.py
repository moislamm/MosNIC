"""Fortinet FortiOS firewall collector (brief §3.2) — two methods,
one family.

API (credential kind ``api_key`` / ``api_key_secret``): Bearer
token, ``GET /api/v2/monitor/system/config/backup?scope=global``
(the FortiOS backup endpoint returns the .conf file). On FortiOS
7.6.0+ a GET returns 405 — the same endpoint is then retried with
POST (Fortinet's own documented change). The response is text,
not JSON, so it is stored as-is.

SSH (credential kind ``ssh``): Netmiko ``fortinet``,
``show full-configuration`` (the complete config, not the
abbreviated `show`).
"""
from __future__ import annotations

from ..collectors import CollectError, CollectResult, Collector, register_collector
from ._base import ApiCollector, SshCollector, base_url_for


class _FortiosApi(ApiCollector):
    default_port = 443

    def collect(self, device, credential: dict, timeout: int = 30):
        base_url = base_url_for(device, credential, self.default_port)
        headers = {"Authorization": f"Bearer {credential.get('secret') or ''}"}
        client = self._client(base_url, headers=headers, timeout=timeout)
        try:
            path = "/api/v2/monitor/system/config/backup?scope=global"
            try:
                resp = client.get(path)
            except Exception as exc:  # noqa: BLE001 — no-raise contract
                return CollectError(
                    reason=self._http_error_reason(exc, "FortiOS config backup"))
            if resp.status_code == 405:
                # FortiOS 7.6.0+: GET is rejected, POST is the way.
                try:
                    resp = client.post(path, json={})
                except Exception as exc:  # noqa: BLE001 — no-raise contract
                    return CollectError(
                        reason=self._http_error_reason(exc, "FortiOS config backup"))
            if resp.status_code in (401, 403):
                return CollectError(
                    reason="FortiOS config backup failed: HTTP "
                           f"{resp.status_code} (check the API token)")
            if resp.status_code != 200:
                return CollectError(
                    reason=f"FortiOS config backup failed: HTTP {resp.status_code}")
            text = resp.text
        finally:
            try:
                client.close()
            except Exception:
                pass
        if not text or not text.strip():
            return CollectError(reason="FortiOS returned an empty config backup")
        return CollectResult(raw=text)


class _FortiosSsh(SshCollector):
    device_type = "fortinet"
    command = "show full-configuration"


class FortiosCollector(Collector):
    family = "fortios"
    label = "Fortinet FortiOS"
    transport = "api"

    def __init__(self, http_client_factory=None, ssh_client_factory=None):
        self._api = _FortiosApi(http_client_factory=http_client_factory)
        self._ssh = _FortiosSsh(ssh_client_factory=ssh_client_factory)

    def collect(self, device, credential: dict, timeout: int = 30):
        kind = (credential.get("kind") or "").lower()
        if kind in ("api_key", "api_key_secret"):
            return self._api.collect(device, credential, timeout)
        if kind == "ssh":
            return self._ssh.collect(device, credential, timeout)
        return CollectError(
            reason="FortiOS needs an api_key credential (API) or an "
                   "ssh credential (CLI) — the stored credential has "
                   f"no usable kind ({kind or 'none'})")


register_collector(FortiosCollector())

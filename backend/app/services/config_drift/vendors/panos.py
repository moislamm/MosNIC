"""Palo Alto PAN-OS firewall collector (brief §3.2) — two methods,
one family.

API (credential kind ``api_key`` / ``api_key_secret``):
``GET /api/?type=config&action=show&xpath=/config/devices/entry``
with the API key in the ``key`` query parameter. The brief's
``action=get`` is NOT used: `get` retrieves the CANDIDATE
(uncommitted) config, and drift must compare the RUNNING config —
`show` is the running config (Palo Alto's own docs). The key is
passed via httpx `params` (URL-encoded, never written into a
literal string) and never logged — error reasons carry only the
HTTP status, never the URL.

SSH (credential kind ``ssh``): Netmiko ``paloalto_panos``,
``show config running``.
"""
from __future__ import annotations

from ..collectors import CollectError, CollectResult, Collector, register_collector
from ._base import ApiCollector, SshCollector, base_url_for


class _PanosApi(ApiCollector):
    default_port = 443

    def collect(self, device, credential: dict, timeout: int = 30):
        base_url = base_url_for(device, credential, self.default_port)
        client = self._client(base_url, headers={}, timeout=timeout)
        try:
            try:
                resp = client.get("/api/", params={
                    "type": "config", "action": "show",
                    "xpath": "/config/devices/entry",
                    "key": credential.get("secret") or ""})
            except Exception as exc:  # noqa: BLE001 — no-raise contract
                return CollectError(
                    reason=self._http_error_reason(exc, "PAN-OS config fetch"))
            if resp.status_code in (401, 403):
                return CollectError(
                    reason="PAN-OS config fetch failed: HTTP "
                           f"{resp.status_code} (check the API key)")
            if resp.status_code != 200:
                return CollectError(
                    reason=f"PAN-OS config fetch failed: HTTP {resp.status_code}")
            text = resp.text
        finally:
            try:
                client.close()
            except Exception:
                pass
        if not text or not text.strip():
            return CollectError(reason="PAN-OS returned an empty running config")
        return CollectResult(raw=text)


class _PanosSsh(SshCollector):
    device_type = "paloalto_panos"
    command = "show config running"


class PanosCollector(Collector):
    family = "panos"
    label = "Palo Alto PAN-OS"
    transport = "api"

    def __init__(self, http_client_factory=None, ssh_client_factory=None):
        self._api = _PanosApi(http_client_factory=http_client_factory)
        self._ssh = _PanosSsh(ssh_client_factory=ssh_client_factory)

    def collect(self, device, credential: dict, timeout: int = 30):
        kind = (credential.get("kind") or "").lower()
        if kind in ("api_key", "api_key_secret"):
            return self._api.collect(device, credential, timeout)
        if kind == "ssh":
            return self._ssh.collect(device, credential, timeout)
        # No kind recorded (or an unknown one): prefer the API when
        # a key-shaped secret is present is guesswork — fail
        # clearly instead of collecting with the wrong method.
        return CollectError(
            reason="PAN-OS needs an api_key credential (API) or an "
                   "ssh credential (CLI) — the stored credential has "
                   f"no usable kind ({kind or 'none'})")


register_collector(PanosCollector())

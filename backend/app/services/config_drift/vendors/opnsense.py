"""OPNsense firewall collector (brief §3.2) — the first-wave, live
target at home (192.168.1.1).

REUSES the firewall engine's client and credential kind (Rev. 4
point 11): ``scanner.firewall_runner.OpnsenseApi`` + the
``firewall_api`` vault kind. No new client is built.

Endpoint resolution (phase 2, verified): the brief's §3.2
``GET /api/core/config/get`` could NOT be confirmed to return the
whole config, while the NAPALM OPNsense driver and the opn_api
client both use ``GET /api/core/backup/download/this`` for
get_config — it returns /conf/config.xml byte-for-byte, exactly
what the drift normaliser (``<revision>``/``<last_change>``
strip-list) and scorer (``<any>1</any>`` from-any rules) were
written against. The endpoint is registered as ``"config"`` in
``API_ENDPOINTS`` and fetched with the client's ``call_text()``
(the endpoint returns XML, so ``call()`` — which parses JSON —
cannot serve it). The scanner import is lazy: if the scanner
package is unavailable, the collector reports itself unusable
rather than failing silently.
"""
from __future__ import annotations

from ..collectors import CollectError, CollectResult, Collector, register_collector


class OpnsenseCollector(Collector):
    family = "opnsense"
    label = "OPNsense"
    transport = "api"

    def __init__(self, api_factory=None):
        # api_factory(base_url, api_key, api_secret, timeout) ->
        # OpnsenseApi-like object with call_text("config"). Tests
        # inject a fake; production builds the real client.
        self._api_factory = api_factory

    def _build_api(self, credential: dict, timeout: int):
        if self._api_factory is not None:
            return self._api_factory(
                credential.get("base_url") or "",
                credential.get("username") or "",
                credential.get("secret") or "", timeout)
        from scanner.firewall_runner import OpnsenseApi
        return OpnsenseApi(
            credential.get("base_url") or "",
            credential.get("username") or "",
            credential.get("secret") or "",
            timeout=timeout, verify_tls=False)

    def collect(self, device, credential: dict, timeout: int = 30):
        if not credential.get("base_url"):
            # The firewall_api row always carries a base_url; a
            # ConfigCredential row does not — fall back to the
            # device itself (the firewall engine's own default).
            credential = dict(credential)
            credential["base_url"] = f"https://{device.ip}"
        try:
            api = self._build_api(credential, timeout)
        except Exception as exc:  # noqa: BLE001 — no-raise contract
            return CollectError(
                reason="OPNsense client unavailable: "
                       f"{type(exc).__name__}")
        try:
            text, error = api.call_text("config")
        except Exception as exc:  # noqa: BLE001 — no-raise contract
            return CollectError(
                reason=f"OPNsense config download failed: {type(exc).__name__}")
        if error:
            return CollectError(reason=f"OPNsense config download failed: {error}")
        if not text or not text.strip():
            return CollectError(reason="OPNsense returned an empty config.xml")
        return CollectResult(raw=text)


register_collector(OpnsenseCollector())

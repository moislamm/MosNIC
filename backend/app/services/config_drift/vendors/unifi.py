"""Ubiquiti UniFi collector (brief §3.4) — classic API.

Two deployments, detected by ``GET /``: a 200 means UniFi OS
(the API lives under ``/proxy/network``); a redirect means a
self-hosted controller (the API lives at ``/api`` on :8443).
Login is ``POST /api/auth/login`` (UniFi OS) or ``POST /api/login``
(self-hosted) with ``{username, password}`` — the session cookie
is held by the one httpx client for the whole collection.
Endpoints (site ``default`` unless the controller lists another
first site): ``rest/wlanconf``, ``rest/networkconf``,
``rest/firewallgroup``, ``rest/firewallrule``, ``rest/setting``,
``stat/device``, plus ``self/sites``.

Credential kind ``api_key`` uses the official Integration API
instead: header ``X-API-KEY``, base ``/proxy/network/integration/v1``,
``GET /sites`` then per-site ``/sites/{siteId}/devices``. (The
Integration API is read-only and deliberately narrower than the
classic API — it is the shape an API-key credential buys.)
"""
from __future__ import annotations

from ..collectors import CollectError, CollectResult, register_collector
from ._base import ApiCollector, base_url_for, canonical_json_str


class UnifiCollector(ApiCollector):
    family = "unifi"
    label = "Ubiquiti UniFi"
    default_port = 8443

    def collect(self, device, credential: dict, timeout: int = 30):
        base_url = base_url_for(device, credential, self.default_port)
        kind = (credential.get("kind") or "").lower()
        if kind == "api_key":
            return self._collect_integration(device, credential, base_url, timeout)
        client = self._client(base_url, headers={}, timeout=timeout)
        try:
            # Detect the deployment: UniFi OS answers GET / with
            # 200; a self-hosted controller redirects.
            try:
                resp = client.get("/")
            except Exception as exc:  # noqa: BLE001 — no-raise contract
                return CollectError(
                    reason=self._http_error_reason(exc, "UniFi controller probe"))
            is_unifi_os = resp.status_code == 200
            prefix = "/proxy/network" if is_unifi_os else ""
            login_path = ("/api/auth/login" if is_unifi_os else "/api/login")
            _, err = self._post_json(
                client, f"{prefix}{login_path}",
                {"username": credential.get("username") or "",
                 "password": credential.get("secret") or ""},
                "UniFi login")
            if err:
                return CollectError(reason=err)
            sites, err = self._get_json_optional(
                client, f"{prefix}/api/self/sites", "UniFi sites")
            if err:
                return CollectError(reason=err)
            site_name = "default"
            if isinstance(sites, dict):
                data = sites.get("data") or []
                if data and isinstance(data[0], dict) and data[0].get("name"):
                    site_name = data[0]["name"]
            blob: dict = {"site": site_name, "sections": {}}
            for name, path in (
                    ("wlanconf", f"{prefix}/api/s/{site_name}/rest/wlanconf"),
                    ("networkconf", f"{prefix}/api/s/{site_name}/rest/networkconf"),
                    ("firewallgroup", f"{prefix}/api/s/{site_name}/rest/firewallgroup"),
                    ("firewallrule", f"{prefix}/api/s/{site_name}/rest/firewallrule"),
                    ("setting", f"{prefix}/api/s/{site_name}/rest/setting"),
                    ("devices", f"{prefix}/api/s/{site_name}/stat/device")):
                data, err = self._get_json_optional(client, path, f"UniFi {name}")
                if err:
                    return CollectError(reason=err)
                blob["sections"][name] = data
            return CollectResult(raw=canonical_json_str(blob))
        finally:
            try:
                client.close()
            except Exception:
                pass

    def _collect_integration(self, device, credential, base_url, timeout):
        headers = {"X-API-KEY": credential.get("secret") or ""}
        client = self._client(base_url, headers=headers, timeout=timeout)
        try:
            sites, err = self._get_json(
                client, "/proxy/network/integration/v1/sites",
                "UniFi Integration API sites")
            if err:
                return CollectError(reason=err)
            blob: dict = {"sites": []}
            for site in sites or []:
                site_id = site.get("id")
                entry = {"site": site, "devices": None}
                if site_id:
                    devices, err = self._get_json_optional(
                        client,
                        f"/proxy/network/integration/v1/sites/{site_id}/devices",
                        "UniFi Integration API devices")
                    if err:
                        return CollectError(reason=err)
                    entry["devices"] = devices
                blob["sites"].append(entry)
            return CollectResult(raw=canonical_json_str(blob))
        finally:
            try:
                client.close()
            except Exception:
                pass


register_collector(UnifiCollector())

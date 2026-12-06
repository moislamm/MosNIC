"""SonicWall firewall collector (brief §3.2) — API only in v1.

Flow (SonicOS API): ``POST /api/sonicos/auth`` with HTTP Basic
auth (username + password) → a bearer token (read from the
response JSON ``token`` field, falling back to a ``token`` /
``Authorization`` response header — the two shapes SonicOS
versions return), then ``Authorization: Bearer <token>`` on:
``GET /api/sonicos/export/current-config/cli`` (the CLI config
backup, text), ``GET /api/sonicos/access-rules/ipv4`` and
``GET /api/sonicos/nat-policies/ipv4``. The three are stored as
one canonical JSON blob (the CLI text as a string value inside
it). No logout call is made — the session expires server-side,
and this package never sends a non-read verb.

SSH is NOT offered in v1: netmiko 4.8.0 has no SonicWall device
type, and guessing a generic type against a SonicWall CLI is not
a collector. An ssh credential therefore fails with a reason
naming the gap.
"""
from __future__ import annotations

from ..collectors import CollectError, CollectResult, Collector, register_collector
from ._base import ApiCollector, base_url_for, canonical_json_str


class SonicwallCollector(ApiCollector):
    family = "sonicwall"
    label = "SonicWall"
    default_port = 443

    def collect(self, device, credential: dict, timeout: int = 30):
        kind = (credential.get("kind") or "").lower()
        if kind == "ssh":
            return CollectError(
                reason="SonicWall is API-only in v1 (netmiko has no "
                       "SonicWall device type) — use an api_key "
                       "credential instead")
        base_url = base_url_for(device, credential, self.default_port)
        client = self._client(base_url, headers={}, timeout=timeout)
        try:
            import base64
            basic = base64.b64encode(
                f"{credential.get('username') or ''}:"
                f"{credential.get('secret') or ''}".encode()).decode()
            try:
                resp = client.post("/api/sonicos/auth",
                                   headers={"Authorization": f"Basic {basic}"})
            except Exception as exc:  # noqa: BLE001 — no-raise contract
                return CollectError(
                    reason=self._http_error_reason(exc, "SonicWall auth"))
            if resp.status_code in (401, 403):
                return CollectError(
                    reason="SonicWall auth failed: HTTP "
                           f"{resp.status_code} (check the credential)")
            if resp.status_code != 200:
                return CollectError(
                    reason=f"SonicWall auth failed: HTTP {resp.status_code}")
            token = None
            try:
                token = (resp.json() or {}).get("token")
            except (ValueError, TypeError):
                token = None
            if not token:
                token = (resp.headers.get("token")
                         or resp.headers.get("Authorization"))
            if not token:
                return CollectError(
                    reason="SonicWall auth succeeded but returned no token")
            headers = {"Authorization": f"Bearer {token}"}
            try:
                client.close()
            except Exception:
                pass
            client = self._client(base_url, headers=headers, timeout=timeout)
            blob: dict = {}
            text, err = self._get_text(
                client, "/api/sonicos/export/current-config/cli",
                "SonicWall config export")
            if err:
                return CollectError(reason=err)
            blob["config_cli"] = text
            for name, path in (
                    ("access_rules", "/api/sonicos/access-rules/ipv4"),
                    ("nat_policies", "/api/sonicos/nat-policies/ipv4")):
                data, err = self._get_json(client, path, f"SonicWall {name}")
                if err:
                    return CollectError(reason=err)
                blob[name] = data
        finally:
            try:
                client.close()
            except Exception:
                pass
        return CollectResult(raw=canonical_json_str(blob))


register_collector(SonicwallCollector())

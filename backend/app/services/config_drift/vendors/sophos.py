"""Sophos Firewall (XG) collector (brief §3.2) — two methods, one
family.

API (credential kind ``api_key_secret`` — username + password):
``POST https://<fw>:4444/webconsole/APIController`` with a FORM
field ``reqxml`` carrying
``<Request><Login><Username>..</Username><Password>..</Password></Login><Get><FirewallRule/></Get></Request>``.
The response is XML, converted to a dict and stored as canonical
JSON. On v17- (and any version that rejects the FirewallRule
tag), the request is retried with ``<SecurityPolicy/>`` instead —
the v17 name for the same object. The password travels inside
the XML body to Sophos's own API; it is never logged and never
stored (the canonical-JSON helper strips secret-named keys).

SSH (credential kind ``ssh``): there is no Sophos Netmiko device
type, so SSH uses the ``generic`` type with ``show firewall-rule``
— a best-effort CLI read. If the box does not answer it, the
failure names the command.
"""
from __future__ import annotations

import xml.etree.ElementTree as ET

from ..collectors import CollectError, CollectResult, Collector, register_collector
from ._base import ApiCollector, SshCollector, base_url_for, canonical_json_str


def _xml_to_dict(elem) -> dict | str:
    """A small XML→dict conversion for the Sophos response (the
    response shape is a flat record list, not a deep tree)."""
    children = list(elem)
    if not children:
        return (elem.text or "").strip()
    out: dict = {}
    for child in children:
        value = _xml_to_dict(child)
        if child.tag in out:
            existing = out[child.tag]
            out[child.tag] = (existing if isinstance(existing, list)
                              else [existing]) + [value]
        else:
            out[child.tag] = value
    return out


class _SophosApi(ApiCollector):
    default_port = 4444

    def _fetch(self, client, username: str, password: str, tag: str):
        xml = (f"<Request><Login><Username>{username}</Username>"
               f"<Password>{password}</Password></Login>"
               f"<Get><{tag}/></Get></Request>")
        try:
            resp = client.post("/webconsole/APIController",
                               data={"reqxml": xml})
        except Exception as exc:  # noqa: BLE001 — no-raise contract
            return None, self._http_error_reason(exc, f"Sophos {tag} fetch")
        if resp.status_code in (401, 403):
            return None, (f"Sophos {tag} fetch failed: HTTP "
                          f"{resp.status_code} (check the credential)")
        if resp.status_code != 200:
            return None, f"Sophos {tag} fetch failed: HTTP {resp.status_code}"
        return resp.text, None

    def collect(self, device, credential: dict, timeout: int = 30):
        base_url = base_url_for(device, credential, self.default_port)
        client = self._client(base_url, headers={}, timeout=timeout)
        try:
            text, err = self._fetch(client, credential.get("username") or "",
                                    credential.get("secret") or "", "FirewallRule")
            if err:
                return CollectError(reason=err)
            if not text or not text.strip():
                return CollectError(reason="Sophos returned an empty API response")
            try:
                parsed = _xml_to_dict(ET.fromstring(text))
            except ET.ParseError:
                return CollectError(
                    reason="Sophos returned XML that could not be parsed")
            if isinstance(parsed, dict) and "FirewallRule" not in parsed:
                # v17- (or a build that does not know the tag): the
                # response carries no FirewallRule record — retry
                # with the old SecurityPolicy tag. If that also
                # returns no record, keep the first response
                # (an empty rulebase is a valid result, not an error).
                text2, err2 = self._fetch(
                    client, credential.get("username") or "",
                    credential.get("secret") or "", "SecurityPolicy")
                if not err2 and text2 and text2.strip():
                    try:
                        parsed2 = _xml_to_dict(ET.fromstring(text2))
                    except ET.ParseError:
                        parsed2 = None
                    if isinstance(parsed2, dict) and "SecurityPolicy" in parsed2:
                        parsed = parsed2
            return CollectResult(raw=canonical_json_str(parsed))
        finally:
            try:
                client.close()
            except Exception:
                pass


class _SophosSsh(SshCollector):
    device_type = "generic"
    command = "show firewall-rule"


class SophosCollector(Collector):
    family = "sophos"
    label = "Sophos Firewall"
    transport = "api"

    def __init__(self, http_client_factory=None, ssh_client_factory=None):
        self._api = _SophosApi(http_client_factory=http_client_factory)
        self._ssh = _SophosSsh(ssh_client_factory=ssh_client_factory)

    def collect(self, device, credential: dict, timeout: int = 30):
        kind = (credential.get("kind") or "").lower()
        if kind in ("api_key", "api_key_secret"):
            return self._api.collect(device, credential, timeout)
        if kind == "ssh":
            return self._ssh.collect(device, credential, timeout)
        return CollectError(
            reason="Sophos needs an api_key_secret credential (API) "
                   "or an ssh credential (CLI) — the stored "
                   f"credential has no usable kind ({kind or 'none'})")


register_collector(SophosCollector())

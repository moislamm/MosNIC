"""Check Point firewall collector (brief §3.2) — Management API,
read-only.

Flow (Check Point Management API R80+): ``POST /web_api/login``
with ``{user, password}`` → ``sid``; every later call is a POST
with header ``X-chkp-sid: <sid>``. The calls are all `show-*`
(read-only queries, details-level full): access rulebase, hosts,
networks, services (TCP + UDP), groups. No logout call is made —
the session expires server-side, and this package never sends a
non-read verb. The response blob is canonical JSON (secrets
stripped to "present" by the base helper).
"""
from __future__ import annotations

from ..collectors import CollectError, CollectResult, Collector, register_collector
from ._base import ApiCollector, base_url_for, canonical_json_str


class CheckpointCollector(ApiCollector):
    family = "checkpoint"
    label = "Check Point"
    default_port = 443

    def collect(self, device, credential: dict, timeout: int = 30):
        base_url = base_url_for(device, credential, self.default_port)
        client = self._client(base_url, headers={}, timeout=timeout)
        try:
            login, err = self._post_json(
                client, "/web_api/login",
                {"user": credential.get("username") or "",
                 "password": credential.get("secret") or ""},
                "Check Point login")
            if err:
                return CollectError(reason=err)
            sid = (login or {}).get("sid")
            if not sid:
                return CollectError(
                    reason="Check Point login succeeded but returned no session id")
            headers = {"X-chkp-sid": sid}
            # Rebuild the client with the session header (the
            # factory builds a fresh client per call site).
            try:
                client.close()
            except Exception:
                pass
            client = self._client(base_url, headers=headers, timeout=timeout)
            blob: dict = {}
            for name, path, payload in (
                    ("access_rulebase", "/web_api/show-access-rulebase",
                     {"details-level": "full"}),
                    ("hosts", "/web_api/show-hosts", {"details-level": "full"}),
                    ("networks", "/web_api/show-networks",
                     {"details-level": "full"}),
                    ("services_tcp", "/web_api/show-services-tcp",
                     {"details-level": "full"}),
                    ("services_udp", "/web_api/show-services-udp",
                     {"details-level": "full"}),
                    ("groups", "/web_api/show-groups",
                     {"details-level": "full"})):
                data, err = self._post_json(client, path, payload,
                                            f"Check Point {name}")
                if err:
                    return CollectError(reason=err)
                blob[name] = data
        finally:
            try:
                client.close()
            except Exception:
                pass
        return CollectResult(raw=canonical_json_str(blob))


register_collector(CheckpointCollector())

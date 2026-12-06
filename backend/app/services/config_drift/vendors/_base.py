"""Shared collector plumbing (1.29.0 phase 2, config-drift-brief.md §4.1).

Two bases, one contract: ``collect(device, credential, timeout=30)``
returns a ``CollectResult`` or a ``CollectError`` and NEVER raises.
Secrets never appear in a reason, a log line, or a stored raw — the
helpers here are the only place a credential value is handled, and
none of them logs it.

- ``SshCollector`` — Netmiko, one fixed command per family. The
  Netmiko import is LAZY (inside the default factory) so importing
  this module never requires netmiko; tests inject a fake factory.
- ``ApiCollector`` — httpx, one fixed endpoint list per family.
  Tests inject a fake HTTP client factory. Only GET, plus POST for
  login / query endpoints that are reads (Sophos reqxml, FortiOS
  backup on 7.6+, Check Point show-*, Ruckus query/ap) — never PUT,
  PATCH or DELETE anywhere in this package (asserted by test).

Credential shape (from orchestration.resolve_credential):
``{"kind", "username", "secret", "source", "scope"}`` — ``secret``
is the DECRYPTED password / API key / JSON blob; ``scope`` is a
locator (controller URL, org id, cloud region/project/subscription,
or a device IP), never a secret. ``base_url`` is present only for
the firewall_api kind (OPNsense).
"""
from __future__ import annotations

import json
import logging
import time

from ..collectors import CollectError, CollectResult, Collector
from ..normalise import _canonical_json

logger = logging.getLogger("mosnic.config_drift")

# Secret-named JSON keys: an API collector that receives one of
# these replaces the VALUE with "present" before storage (§6.5 —
# PSK presence, never the PSK itself). A secret being added or
# removed is still visible (the key appears/disappears); a secret
# being ROTATED is deliberately invisible.
JSON_SECRET_KEYS = {
    "password", "passwd", "psk", "pre_shared_key", "presharedkey",
    "shared_secret", "secret", "api_key", "apikey", "api-key", "token",
    "community", "x_passphrase", "passphrase", "private_key",
    "private-key", "client_secret", "access_token",
    "x_securitykey", "securitykey", "x_psk",
}


def strip_json_secrets(obj):
    """Recursively replace secret-named values with "present"."""
    if isinstance(obj, dict):
        out = {}
        for key, value in obj.items():
            if str(key).lower() in JSON_SECRET_KEYS:
                out[key] = "present"
            else:
                out[key] = strip_json_secrets(value)
        return out
    if isinstance(obj, list):
        return [strip_json_secrets(v) for v in obj]
    return obj


def canonical_json_str(obj) -> str:
    """Canonical JSON for API/cloud collectors: secrets stripped to
    "present", keys sorted, lists sorted by stable id, volatile
    fields dropped (the normalise_json rules). The raw is stable
    across runs, so a hash change means a real change."""
    return json.dumps(_canonical_json(strip_json_secrets(obj)),
                      sort_keys=True, indent=2)


def base_url_for(device, credential: dict, default_port: int,
                 scheme: str = "https") -> str:
    """Base URL for an API collector: the credential scope wins when
    it looks like a URL (Mo can point a controller at a non-default
    host/port there); otherwise https://<device ip>:<port>. The
    device IP is always private (the orchestrator enforces it)."""
    scope = (credential.get("scope") or "").strip()
    if scope.startswith(("http://", "https://")):
        return scope.rstrip("/")
    return f"{scheme}://{device.ip}:{default_port}"


def safe_reason(exc: Exception, prefix: str = "") -> str:
    """A secret-safe error reason: the exception CLASS plus a
    truncated message — never a URL (a PAN-OS URL carries the API
    key in its query string) and never a credential value."""
    text = str(exc)[:200]
    # Strip anything that looks like a URL query string.
    if "?" in text:
        text = text.split("?", 1)[0]
    return f"{prefix}{type(exc).__name__}: {text}" if text else (
        f"{prefix}{type(exc).__name__}")


class _Deadline:
    """A monotonic deadline for multi-request collectors (Meraki
    per-network, Catalyst Center per-device)."""

    def __init__(self, timeout: int):
        self._end = time.monotonic() + max(1, int(timeout or 30))

    def remaining(self) -> float:
        return max(0.0, self._end - time.monotonic())

    def expired(self) -> bool:
        return self.remaining() <= 0


# ---------------------------------------------------------------------------
# SSH (Netmiko)
# ---------------------------------------------------------------------------

def _default_ssh_factory(device_type: str, host: str, username: str,
                         password: str, timeout: int):
    """Build a real Netmiko connection. Lazy import: the collector
    modules must import without netmiko installed."""
    from netmiko import ConnectHandler
    return ConnectHandler(device_type=device_type, host=host,
                          username=username, password=password,
                          timeout=timeout, fast_cli=False)


class SshCollector(Collector):
    """One fixed Netmiko command per family. ``device_type`` is the
    Netmiko device type, ``command`` the fixed command string —
    never built from user input. No `enable` support in v1 (§3.1):
    the read-only user must be able to run the command at privilege
    1; a device that needs `enable` fails with a clear reason."""
    transport = "ssh"
    device_type: str = ""
    command: str = ""

    def __init__(self, ssh_client_factory=None):
        self._ssh_client_factory = ssh_client_factory

    def _connect(self, device, credential: dict, timeout: int):
        factory = self._ssh_client_factory or _default_ssh_factory
        return factory(device_type=self.device_type, host=device.ip,
                       username=credential.get("username") or "",
                       password=credential.get("secret") or "",
                       timeout=timeout)

    def _run(self, device, credential: dict, timeout: int) -> str:
        conn = self._connect(device, credential, timeout)
        try:
            out = conn.send_command(self.command)
        finally:
            try:
                conn.disconnect()
            except Exception:
                pass
        return out or ""

    def collect(self, device, credential: dict, timeout: int = 30):
        try:
            out = self._run(device, credential, timeout)
        except Exception as exc:  # noqa: BLE001 — collector contract is no-raise
            return CollectError(reason=self._ssh_error_reason(exc))
        if not out.strip():
            return CollectError(
                reason=f"SSH command {self.command!r} returned no output")
        return CollectResult(raw=out)

    def _ssh_error_reason(self, exc: Exception) -> str:
        # Netmiko's auth exception class is importable without a
        # connection; a missing netmiko install raises ImportError
        # from the lazy factory instead.
        try:
            from netmiko.exceptions import NetmikoAuthenticationException
            if isinstance(exc, NetmikoAuthenticationException):
                return ("SSH authentication failed — check the read-only "
                        "credential for this device")
        except ImportError:
            pass
        if isinstance(exc, ImportError):
            return "netmiko is not installed in this image — cannot collect via SSH"
        return safe_reason(exc, prefix="SSH collection failed: ")


class MultiCommandSshCollector(SshCollector):
    """An SSH collector that runs a FIXED list of commands and
    concatenates the outputs with section headers (WatchGuard: no
    single show-running-config exists)."""
    commands: list[str] = []

    def _run(self, device, credential: dict, timeout: int) -> str:
        conn = self._connect(device, credential, timeout)
        try:
            sections = []
            for cmd in self.commands:
                out = conn.send_command(cmd) or ""
                sections.append(f"# --- {cmd} ---\n{out}")
            return "\n".join(sections)
        finally:
            try:
                conn.disconnect()
            except Exception:
                pass


# ---------------------------------------------------------------------------
# HTTP API (httpx)
# ---------------------------------------------------------------------------

def _default_http_factory(base_url: str, headers: dict | None,
                          timeout: int, verify: bool):
    """Build a real httpx client. Lazy import, same reason as SSH.
    trust_env=False: these clients only talk to the private LAN
    (or a named cloud API) directly — a host proxy env var must
    never route drift traffic through an egress proxy, and this
    VM's no_proxy (bracketed IPv6 literals) makes httpx 0.28.1
    raise InvalidURL while parsing the env. Same convention as
    upgrader_client.py and the ARP stub test."""
    import httpx
    return httpx.Client(base_url=base_url, headers=headers or {},
                        timeout=timeout, verify=verify, trust_env=False)


class ApiCollector(Collector):
    """One fixed endpoint list per family. ``verify_tls`` is False
    for on-box APIs (self-signed certs on the private LAN, same as
    the OPNsense client's default) and True for cloud-managed APIs
    (Meraki, Mist, Aruba Central — public internet)."""
    transport = "api"
    verify_tls: bool = False
    default_port: int = 443

    def __init__(self, http_client_factory=None, sleep_fn=None):
        self._http_client_factory = http_client_factory
        self._sleep = sleep_fn or time.sleep

    def _client(self, base_url: str, headers: dict | None, timeout: int):
        factory = self._http_client_factory or _default_http_factory
        return factory(base_url=base_url, headers=headers or {},
                       timeout=timeout, verify=self.verify_tls)

    def _http_error_reason(self, exc: Exception, what: str) -> str:
        # httpx errors can carry the request URL — and a PAN-OS URL
        # carries the API key — so only the class + status survive.
        status = getattr(getattr(exc, "response", None), "status_code", None)
        if status is not None:
            return f"{what} failed: HTTP {status}"
        return safe_reason(exc, prefix=f"{what} failed: ")

    def _get_json(self, client, path: str, what: str):
        """GET + parse JSON. Returns (obj, error_reason_or_None)."""
        try:
            resp = client.get(path)
        except Exception as exc:  # noqa: BLE001 — no-raise contract
            return None, self._http_error_reason(exc, what)
        if resp.status_code == 401 or resp.status_code == 403:
            return None, f"{what} failed: HTTP {resp.status_code} (check the credential)"
        if resp.status_code != 200:
            return None, f"{what} failed: HTTP {resp.status_code}"
        try:
            return resp.json(), None
        except (ValueError, TypeError):
            return None, f"{what} returned non-JSON data"

    def _get_json_optional(self, client, path: str, what: str):
        """GET + parse JSON, but a 404 means "this endpoint does not
        exist on this version" — skip it, do not fail the
        collection. Returns (obj_or_None, error_or_None); a 404
        returns (None, None)."""
        try:
            resp = client.get(path)
        except Exception as exc:  # noqa: BLE001 — no-raise contract
            return None, self._http_error_reason(exc, what)
        if resp.status_code == 404:
            return None, None
        if resp.status_code == 401 or resp.status_code == 403:
            return None, f"{what} failed: HTTP {resp.status_code} (check the credential)"
        if resp.status_code != 200:
            return None, f"{what} failed: HTTP {resp.status_code}"
        try:
            return resp.json(), None
        except (ValueError, TypeError):
            return None, f"{what} returned non-JSON data"

    def _get_text(self, client, path: str, what: str):
        """GET + raw text. Returns (text, error_reason_or_None)."""
        try:
            resp = client.get(path)
        except Exception as exc:  # noqa: BLE001 — no-raise contract
            return None, self._http_error_reason(exc, what)
        if resp.status_code == 401 or resp.status_code == 403:
            return None, f"{what} failed: HTTP {resp.status_code} (check the credential)"
        if resp.status_code != 200:
            return None, f"{what} failed: HTTP {resp.status_code}"
        return resp.text, None

    def _post_json(self, client, path: str, payload, what: str):
        """POST a JSON body, parse a JSON response. Used for login
        and read-only query endpoints only (never a config write)."""
        try:
            resp = client.post(path, json=payload)
        except Exception as exc:  # noqa: BLE001 — no-raise contract
            return None, self._http_error_reason(exc, what)
        if resp.status_code == 401 or resp.status_code == 403:
            return None, f"{what} failed: HTTP {resp.status_code} (check the credential)"
        if resp.status_code != 200:
            return None, f"{what} failed: HTTP {resp.status_code}"
        try:
            return resp.json(), None
        except (ValueError, TypeError):
            return None, f"{what} returned non-JSON data"

"""HPE Aruba switch collector (brief §3.1) — TWO models, one
registry key, one file.

- ArubaOS CX / AOS-CX: Netmiko ``aruba_os``, ``show running-config``.
- Comware (H3C-based): Netmiko ``hp_comware``,
  ``display current-configuration``.

The registry has a single ``aruba`` key (phase 1), so the collector
tries ArubaOS first and falls back to Comware when the device does
not answer as ArubaOS (prompt/device-type failure). An
AUTHENTICATION failure never falls back — wrong credentials are
wrong credentials, and retrying them against a second device type
wastes the timeout and doubles the failed-login noise. The
fallback is split across the one per-device timeout budget.
"""
from __future__ import annotations

import time

from ..collectors import CollectError, CollectResult, register_collector
from ._base import SshCollector


class ArubaCollector(SshCollector):
    family = "aruba"
    label = "HPE Aruba (ArubaOS / Comware)"
    device_type = "aruba_os"
    command = "show running-config"

    _FALLBACK_DEVICE_TYPE = "hp_comware"
    _FALLBACK_COMMAND = "display current-configuration"

    def collect(self, device, credential: dict, timeout: int = 30):
        started = time.monotonic()
        try:
            out = self._run(device, credential, timeout)
        except Exception as exc:  # noqa: BLE001 — no-raise contract
            try:
                from netmiko.exceptions import NetmikoAuthenticationException
                if isinstance(exc, NetmikoAuthenticationException):
                    return CollectError(reason=self._ssh_error_reason(exc))
            except ImportError:
                pass
            if isinstance(exc, ImportError):
                return CollectError(reason=self._ssh_error_reason(exc))
            # Not ArubaOS (or not answering as it) — try Comware
            # with whatever of the timeout budget is left.
            remaining = max(5, int(timeout - (time.monotonic() - started)))
            try:
                conn = self._connect_with(device, credential, remaining,
                                          self._FALLBACK_DEVICE_TYPE)
                try:
                    out = conn.send_command(self._FALLBACK_COMMAND) or ""
                finally:
                    try:
                        conn.disconnect()
                    except Exception:
                        pass
            except Exception as exc2:  # noqa: BLE001 — no-raise contract
                return CollectError(
                    reason="Aruba collection failed (tried ArubaOS "
                           f"'show running-config' then Comware "
                           f"'display current-configuration'): "
                           f"{self._ssh_error_reason(exc2)}")
            if not out.strip():
                return CollectError(
                    reason="Comware 'display current-configuration' returned no output")
            return CollectResult(raw=out)
        if not out.strip():
            return CollectError(
                reason="SSH command 'show running-config' returned no output")
        return CollectResult(raw=out)

    def _connect_with(self, device, credential: dict, timeout: int,
                      device_type: str):
        from ._base import _default_ssh_factory
        factory = self._ssh_client_factory or _default_ssh_factory
        return factory(device_type=device_type, host=device.ip,
                       username=credential.get("username") or "",
                       password=credential.get("secret") or "",
                       timeout=timeout)


register_collector(ArubaCollector())

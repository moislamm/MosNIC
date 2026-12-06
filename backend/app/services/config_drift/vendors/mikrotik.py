"""MikroTik RouterOS router collector (brief §3.3) — the only
router-only model (Cisco/Juniper routers reuse the switch models).

SSH, Netmiko ``mikrotik_routeros``, ``export`` — the RouterOS
``export`` command prints the whole config in a re-importable,
diff-friendly form.
"""
from __future__ import annotations

from ..collectors import register_collector
from ._base import SshCollector


class MikrotikCollector(SshCollector):
    family = "mikrotik"
    label = "MikroTik RouterOS"
    device_type = "mikrotik_routeros"
    command = "export"


register_collector(MikrotikCollector())

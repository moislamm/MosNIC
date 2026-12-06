"""Cisco NX-OS switch collector (brief §3.1).

SSH, Netmiko ``cisco_nxos``, ``show running-config``. NX-OS is a
different model from IOS (different CLI/prompt handling) even
though the command string is the same.
"""
from __future__ import annotations

from ..collectors import register_collector
from ._base import SshCollector


class CiscoNxosCollector(SshCollector):
    family = "cisco_nxos"
    label = "Cisco NX-OS"
    device_type = "cisco_nxos"
    command = "show running-config"


register_collector(CiscoNxosCollector())

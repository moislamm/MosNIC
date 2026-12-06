"""Cisco IOS / IOS-XE switch + router collector (brief §3.1/§3.3).

SSH, Netmiko ``cisco_ios``, ``show running-config``. The same model
serves IOS routers (§3.3 — a router is a Cisco device with a
different role, not a different collector; a device is collected
once, under one family). No `enable` support in v1 (see _base.py):
the read-only user must be able to run the command at privilege 1.
"""
from __future__ import annotations

from ..collectors import register_collector
from ._base import SshCollector


class CiscoIosCollector(SshCollector):
    family = "cisco_ios"
    label = "Cisco IOS / IOS-XE"
    device_type = "cisco_ios"
    command = "show running-config"


register_collector(CiscoIosCollector())

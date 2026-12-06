"""Dell OS10 switch collector (brief §3.1).

SSH, Netmiko ``dell_os10``, ``show running-configuration`` (the
OS10 command spells it out — not ``show running-config``).
"""
from __future__ import annotations

from ..collectors import register_collector
from ._base import SshCollector


class DellOs10Collector(SshCollector):
    family = "dell_os10"
    label = "Dell OS10"
    device_type = "dell_os10"
    command = "show running-configuration"


register_collector(DellOs10Collector())

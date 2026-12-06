"""Arista EOS switch collector (brief §3.1).

SSH, Netmiko ``arista_eos``, ``show running-config``.
"""
from __future__ import annotations

from ..collectors import register_collector
from ._base import SshCollector


class AristaEosCollector(SshCollector):
    family = "arista_eos"
    label = "Arista EOS"
    device_type = "arista_eos"
    command = "show running-config"


register_collector(AristaEosCollector())

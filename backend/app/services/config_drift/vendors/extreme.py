"""Extreme switch collector (brief §3.1) — EXOS and VOSS.

SSH, Netmiko ``extreme_exos``, ``show configuration``. VOSS
shares the EXOS CLI shape closely enough for one model in v1; if
a VOSS box answers differently, its failure names the command and
the model file is where a VOSS variant lands.
"""
from __future__ import annotations

from ..collectors import register_collector
from ._base import SshCollector


class ExtremeCollector(SshCollector):
    family = "extreme"
    label = "Extreme (EXOS / VOSS)"
    device_type = "extreme_exos"
    command = "show configuration"


register_collector(ExtremeCollector())

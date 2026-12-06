"""Juniper SRX firewall collector (brief §3.2).

SSH, Netmiko ``juniper_junos``, ``show configuration | display
set`` — the same model as the Junos switch collector (§3.3: a
Juniper device is collected once, under one family).
"""
from __future__ import annotations

from ..collectors import register_collector
from .juniper_junos import JunosSshCollector


class SrxCollector(JunosSshCollector):
    family = "srx"
    label = "Juniper SRX"


register_collector(SrxCollector())

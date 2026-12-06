"""Juniper Junos switch collector (brief §3.1) — also the base for
the SRX collector (vendors/srx.py, §3.2: same Netmiko type and
command, a different family/role).

SSH, Netmiko ``juniper_junos``, ``show configuration | display
set`` — the set format is the diff-friendly form. The brief's
parenthetical ("the XML form is kept as the raw copy") is read as
the set form being the collected raw: the collector returns ONE
raw artifact and the table's "What is collected" is "Full
configuration in set format". The XML form is not fetched as well.
"""
from __future__ import annotations

from ..collectors import register_collector
from ._base import SshCollector


class JunosSshCollector(SshCollector):
    device_type = "juniper_junos"
    command = "show configuration | display set"


class JuniperJunosCollector(JunosSshCollector):
    family = "juniper_junos"
    label = "Juniper Junos"


register_collector(JuniperJunosCollector())

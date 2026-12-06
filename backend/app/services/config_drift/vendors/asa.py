"""Cisco ASA / FTD firewall collector (brief §3.2).

SSH, Netmiko ``cisco_asa``, ``show running-config``.

FTD via FMC is NOT built in v1 (recorded gap): an FMC-managed FTD
needs a second, separate API client (FMC token auth, domain UUID
discovery, policy endpoints) — the brief names the pattern but the
client is a build of its own, and no FMC exists at home to prove
it against. An FTD that answers SSH directly is collected by this
model; an FMC-managed one fails with a reason naming the gap.
"""
from __future__ import annotations

from ..collectors import register_collector
from ._base import SshCollector


class AsaCollector(SshCollector):
    family = "asa"
    label = "Cisco ASA / FTD"
    device_type = "cisco_asa"
    command = "show running-config"


register_collector(AsaCollector())

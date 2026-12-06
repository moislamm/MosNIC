"""Cisco WLC collector (brief §3.4).

SSH, Netmiko ``cisco_wlc``, ``show run-config`` — the WLC's own
running config (WLANs, RF profiles, AP groups, auth). The
Catalyst Center half of the brief's row lives in
vendors/catalyst_center.py (a separate registry key). APs are NOT
collected (§3.4 — the controller is the source of truth).
"""
from __future__ import annotations

from ..collectors import register_collector
from ._base import SshCollector


class WlcCollector(SshCollector):
    family = "wlc"
    label = "Cisco WLC / Catalyst Center"
    device_type = "cisco_wlc"
    command = "show run-config"


register_collector(WlcCollector())

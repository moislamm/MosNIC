"""Netgear managed-switch collector (brief §3.1).

SSH, Netmiko ``netgear_prosafe``, ``show running-config``.
Netmiko has no bare ``netgear`` device type — the ProSAFE type is
the one that exists in netmiko 4.8.0, and it is the type for
Netgear's managed (ProSAFE) switches.

The brief's "web/API where it does not [offer SSH]" half is NOT
built in v1: there is no documented on-box config-export API for
Netgear managed switches — the alternative is the Insight cloud
service, which needs a sign-up and is excluded by §0 ("no sign-up,
no new service"). A model that offers neither SSH nor an API is
therefore a collection failure naming the limitation, not a silent
skip (the orchestrator records it as a low-severity finding).
"""
from __future__ import annotations

from ..collectors import register_collector
from ._base import SshCollector


class NetgearCollector(SshCollector):
    family = "netgear"
    label = "Netgear (managed)"
    device_type = "netgear_prosafe"
    command = "show running-config"


register_collector(NetgearCollector())

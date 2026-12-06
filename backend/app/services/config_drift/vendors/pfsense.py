"""pfSense firewall collector (brief §3.2).

SSH, ``cat /cf/conf/config.xml`` — the whole config.xml, the same
file the API package would return. The brief lists the API package
first, but the package is an optional add-on Mo may not have
installed; SSH reads the same file with no add-on. Netmiko has no
pfSense device type, so the ``linux`` type is used.

ASSUMPTION (recorded): the read-only SSH user must land in a
shell, not the pfSense console menu. A user that gets the menu
fails prompt detection and the collection fails with a reason
naming it — the collector never navigates the menu.
"""
from __future__ import annotations

from ..collectors import register_collector
from ._base import SshCollector


class PfsenseCollector(SshCollector):
    family = "pfsense"
    label = "pfSense"
    device_type = "linux"
    command = "cat /cf/conf/config.xml"


register_collector(PfsenseCollector())

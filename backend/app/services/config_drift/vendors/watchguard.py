"""WatchGuard Firebox collector (brief §3.2).

SSH, Netmiko ``generic`` (no WatchGuard device type exists in
netmiko 4.8.0), a FIXED list of `show` section commands whose
outputs are concatenated with section headers.

Why a list, not one command: the Fireware CLI has NO single
"show running-config". Its `export config` writes to an FTP/TFTP
location (an external server MosNIC must not require), and there
is no documented on-box config-export API. The section list below
is the v1 approximation from the Fireware CLI Reference
(v12.12): policies, interfaces, VLANs, users, device-management
users, VPN, global settings, auth settings, wireless. Sections
the list misses (proxy actions, NAT, ...) are a known gap — the
collector is honest about being section-based, and the harness
stubs each `show` command's output.
"""
from __future__ import annotations

from ..collectors import register_collector
from ._base import MultiCommandSshCollector


class WatchguardCollector(MultiCommandSshCollector):
    family = "watchguard"
    label = "WatchGuard"
    device_type = "generic"
    commands = [
        "show policy",
        "show interface",
        "show vlan",
        "show users",
        "show device-mgmt-user",
        "show vpn-setting",
        "show global-setting",
        "show auth-setting",
        "show wireless",
    ]


register_collector(WatchguardCollector())

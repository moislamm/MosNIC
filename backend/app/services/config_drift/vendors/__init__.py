"""Config-drift collector models (1.29.0 phase 2).

One module per vendor family. Importing this package registers
every collector with the registry in ``collectors.py`` (each
module calls ``register_collector`` at import time).

NOTE: this lives in a ``vendors/`` subpackage, not a
``collectors/`` directory — a directory named ``collectors``
cannot coexist with the ``collectors.py`` registry module (the
same shadowing lesson as phase 1's ``config_drift.py``).
"""
from __future__ import annotations

from . import arista_eos  # noqa: F401
from . import aruba  # noqa: F401
from . import aruba_central  # noqa: F401
from . import asa  # noqa: F401
from . import catalyst_center  # noqa: F401
from . import checkpoint  # noqa: F401
from . import cisco_ios  # noqa: F401
from . import cisco_nxos  # noqa: F401
from . import cloud  # noqa: F401
from . import dell_os10  # noqa: F401
from . import extreme  # noqa: F401
from . import fortios  # noqa: F401
from . import juniper_junos  # noqa: F401
from . import meraki  # noqa: F401
from . import mikrotik  # noqa: F401
from . import mist  # noqa: F401
from . import netgear  # noqa: F401
from . import omada  # noqa: F401
from . import opnsense  # noqa: F401
from . import panos  # noqa: F401
from . import pfsense  # noqa: F401
from . import ruckus  # noqa: F401
from . import sophos  # noqa: F401
from . import sonicwall  # noqa: F401
from . import srx  # noqa: F401
from . import unifi  # noqa: F401
from . import watchguard  # noqa: F401
from . import wlc  # noqa: F401

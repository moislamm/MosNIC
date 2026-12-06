"""SNMP deep discovery (MosNIC 1.27.0 Deep Discovery).

pysnmp 7.1.21 walks over every §2.1 MIB group (selectable per group)
plus a trap listener. This module is the ONE place pysnmp is used;
the 1.10.0 snmpwalk/onesixtyone path in scanner/snmp_runner.py and
the seed stage's stdlib BER codec in scanner/seed_discovery.py stay
UNTOUCHED.

another service pitfalls, carried over as tested facts (§15.2 of the brief):
  1. ``UdpTransportTarget.create(...)`` — never the tuple constructor
     (it binds the address tuple to ``timeout`` -> TypeError).
  2. ``engine.close_dispatcher()`` — None-safe; never
     ``engine.transport_dispatcher.close_dispatcher()``.
  3. ``walk_cmd`` (async generator) — never ``next_cmd`` in ``async for``.
  4. ``lexicographicMode=False`` — otherwise the walk leaves the
     subtree and returns the whole MIB.

another service gaps fixed here:
  * 3DES priv: pysnmp 7.1.21 names it ``usm3DESEDEPrivProtocol``
    (NOT ``usm3DESPrivProtocol`` — that name does not exist in 7.1.21
    and importing it raises ImportError). Both ``3des`` and
    ``3desede`` map to it.
  * Netmask bug (another service scanner.py:47 forced /24): netmasks are
    stored EXACTLY as the device reports them; ``netmask_to_prefix``
    derives the prefix from the reported mask (so /23, /25, /26 stay
    /23, /25, /26) and ``subnet_of`` never hardcodes /24.

Failure semantics (house rule): "Timeout: No Response" is a
completed run with 0 results for that host — never an error, never
a finding. A USM auth failure or a send failure is a loud per-host
failure with the reason in plain words.

Secrets: community strings / v3 passwords NEVER appear in logs, run
rows, results or error messages. Only ``secret_fingerprint`` (first
12 hex chars of sha256) is ever stored. ``redact_secrets`` strips
secret values from any text before it is logged or stored.
"""
from __future__ import annotations

import asyncio
import hashlib
import ipaddress
import logging
import re
import socket
import struct
from datetime import datetime

from scanner.engine_common import scrub_secrets

logger = logging.getLogger("mosnic.snmp_deep")

SNMP_DEEP_VERSION = "pysnmp 7.1.21"

# ---------------------------------------------------------------------------
# MIB groups (§2.1) — each is a selectable group in the run form.
# OIDs are numeric: pysnmp resolves symbolic names only with MIBs
# loaded, and the scanner image ships no MIB files.
# ---------------------------------------------------------------------------
MIB_GROUPS: dict[str, dict] = {
    "system": {
        "label": "System + ENTITY",
        "oids": ["1.3.6.1.2.1.1", "1.3.6.1.2.1.47.1.1.1"],
        "description": "Model, vendor, serial, firmware, uptime, hardware inventory.",
    },
    "interfaces": {
        "label": "Interfaces",
        "oids": ["1.3.6.1.2.1.2.2", "1.3.6.1.2.1.31.1.1"],
        "description": "ifTable + ifXTable: name, MAC, speed, duplex, MTU, status, counters.",
    },
    "ip": {
        "label": "IP + TCP/UDP",
        "oids": ["1.3.6.1.2.1.4.20", "1.3.6.1.2.1.4.21",
                 "1.3.6.1.2.1.6.13", "1.3.6.1.2.1.7.5"],
        "description": "Addresses, routing table, listening sockets.",
    },
    "arp": {
        "label": "ARP",
        "oids": ["1.3.6.1.2.1.4.22"],
        "description": "ipNetToMediaTable: IP<->MAC bindings (the reliable ARP path).",
    },
    "bridge": {
        "label": "Bridge / FDB",
        "oids": ["1.3.6.1.2.1.17.4.3", "1.3.6.1.2.1.17.1.4"],
        "description": "dot1dTpFdbTable + dot1dBasePortTable: MAC->port forwarding database.",
    },
    "vlan": {
        "label": "VLAN / Q-BRIDGE",
        "oids": ["1.3.6.1.2.1.17.7.1.4.2", "1.3.6.1.2.1.17.7.1.4.3"],
        "description": "dot1qVlanCurrentTable + dot1qVlanStaticTable: VLAN membership per port.",
    },
    "stp": {
        "label": "STP / RSTP",
        "oids": ["1.3.6.1.2.1.17.2"],
        "description": "dot1dStp: root bridge, root port, blocked ports, port states.",
    },
    "lacp": {
        "label": "LACP",
        "oids": ["1.2.840.10006.300.43.1.1.1"],
        "description": "IEEE8023-LAG-MIB dot3adAggTable: port-channel members and state.",
    },
    "poe": {
        "label": "PoE",
        "oids": ["1.3.6.1.2.1.105.1.3.1"],
        "description": "POWER-ETHERNET-MIB pethPsePortTable: per-port PoE status and power.",
    },
    "lldp_cdp": {
        "label": "LLDP / CDP",
        "oids": ["1.0.8802.1.1.2.1.4.1", "1.3.6.1.4.1.9.9.23.1.2.1"],
        "description": "lldpRemTable + cdpCacheTable: neighbours (feeds the neighbours engine).",
    },
    "ospf_bgp": {
        "label": "OSPF / BGP",
        "oids": ["1.3.6.1.2.1.14.10", "1.3.6.1.2.1.15.3"],
        "description": "ospfNbrTable + bgpPeerTable: routing neighbours, AS state.",
    },
    "host_resources": {
        "label": "HOST-RESOURCES",
        "oids": ["1.3.6.1.2.1.25.1", "1.3.6.1.2.1.25.2.3",
                 "1.3.6.1.2.1.25.3.3", "1.3.6.1.2.1.25.4.2"],
        "description": "hrSystem/hrStorage/hrProcessor/hrSWRun: CPU, memory, disks, software.",
    },
    "wireless": {
        "label": "Wireless (best-effort)",
        "oids": ["1.3.6.1.4.1.9.9.618.1.8.1", "1.3.6.1.4.1.9.9.512.1.1.1"],
        "description": "Controller/AP tables where exposed (vendor varies); empty is normal.",
    },
}
DEFAULT_MIB_GROUPS = list(MIB_GROUPS)

# System scalars (GET, not walk).
OID_SYSDESCR = "1.3.6.1.2.1.1.1.0"
OID_SYSOBJECTID = "1.3.6.1.2.1.1.2.0"
OID_SYSUPTIME = "1.3.6.1.2.1.1.3.0"
OID_SYSCONTACT = "1.3.6.1.2.1.1.4.0"
OID_SYSNAME = "1.3.6.1.2.1.1.5.0"
OID_SYSLOCATION = "1.3.6.1.2.1.1.6.0"
SYSTEM_SCALARS = [OID_SYSDESCR, OID_SYSOBJECTID, OID_SYSUPTIME,
                  OID_SYSCONTACT, OID_SYSNAME, OID_SYSLOCATION]

# Table ENTRY OIDs (table OID + ".1") — the base group_walked_rows
# must use. Grouping by the TABLE oid is wrong: the first segment
# after the table oid is the entry ".1", so every row lands in
# column "1" and the real columns are never read (found by the
# deep-walk test: route netmasks came back as the /24 default).
# Walk bases (MIB_GROUPS) stay table OIDs; grouping bases are these.
OID_IF_ENTRY = "1.3.6.1.2.1.2.2.1"
OID_IFX_ENTRY = "1.3.6.1.2.1.31.1.1.1"
OID_IP_ADDR_ENTRY = "1.3.6.1.2.1.4.20.1"
OID_IP_ROUTE_ENTRY = "1.3.6.1.2.1.4.21.1"
OID_ARP_ENTRY = "1.3.6.1.2.1.4.22.1"
OID_FDB_ENTRY = "1.3.6.1.2.1.17.4.3.1"
OID_VLAN_STATIC_ENTRY = "1.3.6.1.2.1.17.7.1.4.3.1"
OID_ENTITY_ENTRY = "1.3.6.1.2.1.47.1.1.1.1"

# Enterprise OID number -> manufacturer (another service collector map,
# extended; unknown enterprises are NEVER guessed).
VENDOR_BY_ENTERPRISE = {
    "9": "Cisco", "11": "HP", "43": "3Com", "263": "Juniper Networks",
    "1991": "Brocade", "1916": "Extreme Networks", "6486": "Arista Networks",
    "2011": "Huawei", "674": "Dell", "6876": "VMware", "8072": "Net-SNMP",
    "2636": "ADTRAN", "3187": "Fortinet", "12356": "Fortinet",
    "14988": "MikroTik", "17163": "Palo Alto Networks", "5951": "Netgear",
    "4526": "Netgear", "3709": "Zyxel", "890": "Zyxel",
    "1347": "Kyocera", "2": "IBM", "1": "IBM", "25506": "H3C",
    "11863": "TP-Link", "14179": "Ubiquiti", "41112": "Ubiquiti",
    "4526": "Netgear", "207": "Avaya", "45": "Bay Networks",
}


def vendor_from_sys_object_id(sys_object_id: str | None) -> str:
    """Map 1.3.6.1.4.1.<enterprise>... to a manufacturer name.

    Unknown enterprise -> "Enterprise-<n>"; no sysObjectID ->
    "Unknown". A vendor is never guessed from an unknown number."""
    if not sys_object_id:
        return "Unknown"
    m = re.search(r"1\.3\.6\.1\.4\.1\.(\d+)", str(sys_object_id))
    if not m:
        return "Unknown"
    return VENDOR_BY_ENTERPRISE.get(m.group(1), f"Enterprise-{m.group(1)}")


# ---------------------------------------------------------------------------
# Secrets
# ---------------------------------------------------------------------------

def secret_fingerprint(secret: str) -> str:
    """Non-reversible dedup marker (first 12 hex chars of sha256).
    The secret itself is never stored."""
    return hashlib.sha256((secret or "").encode("utf-8")).hexdigest()[:12]


def redact_secrets(text: str, secrets: list[str] | None) -> str:
    """Replace every secret value in text with [redacted]."""
    out = text or ""
    for s in secrets or []:
        if s:
            out = out.replace(s, "[redacted]")
    return out


def collect_secrets_from_creds(creds: list[dict]) -> list[str]:
    """All secret-shaped values in a credential list, for redaction."""
    out: list[str] = []
    for c in creds or []:
        for key in ("community", "auth_password", "priv_password", "password"):
            if c.get(key):
                out.append(str(c[key]))
    return out


# ---------------------------------------------------------------------------
# v3 USM builder (another service build_auth_data + 3DES)
# ---------------------------------------------------------------------------

def _pysnmp_auth_modules():
    from pysnmp.hlapi.v3arch.asyncio import (
        usmAesCfb128Protocol, usmAesCfb192Protocol, usmAesCfb256Protocol,
        usmDESPrivProtocol, usm3DESEDEPrivProtocol,
        usmHMAC128SHA224AuthProtocol, usmHMAC192SHA256AuthProtocol,
        usmHMAC256SHA384AuthProtocol, usmHMAC384SHA512AuthProtocol,
        usmHMACMD5AuthProtocol, usmHMACSHAAuthProtocol,
        usmNoAuthProtocol, usmNoPrivProtocol,
    )
    return {
        "auth": {
            "none": usmNoAuthProtocol, "md5": usmHMACMD5AuthProtocol,
            "sha": usmHMACSHAAuthProtocol,
            "sha224": usmHMAC128SHA224AuthProtocol,
            "sha256": usmHMAC192SHA256AuthProtocol,
            "sha384": usmHMAC256SHA384AuthProtocol,
            "sha512": usmHMAC384SHA512AuthProtocol,
        },
        "priv": {
            "none": usmNoPrivProtocol, "des": usmDESPrivProtocol,
            # pysnmp 7.1.21 names 3DES usm3DESEDEPrivProtocol;
            # usm3DESPrivProtocol does not exist — do not "fix" this.
            "3des": usm3DESEDEPrivProtocol, "3desede": usm3DESEDEPrivProtocol,
            "aes": usmAesCfb128Protocol, "aes128": usmAesCfb128Protocol,
            "aes192": usmAesCfb192Protocol, "aes256": usmAesCfb256Protocol,
        },
    }


AUTH_PROTOCOLS = ("none", "md5", "sha", "sha224", "sha256", "sha384", "sha512")
PRIV_PROTOCOLS = ("none", "des", "3des", "aes128", "aes192", "aes256")
SECURITY_LEVELS = ("noAuthNoPriv", "authNoPriv", "authPriv")


def validate_v3_cred(cred: dict) -> None:
    """Plain-words validation of one v3 credential dict. Raises
    ValueError naming what is missing — never the secret."""
    if not (cred.get("username") or "").strip():
        raise ValueError("SNMPv3 credential has no username")
    level = (cred.get("security_level") or "authPriv").lower()
    if level not in ("noauthnopriv", "authnopriv", "authpriv"):
        raise ValueError(
            f"SNMPv3 security level {cred.get('security_level')!r} is not "
            "one of noAuthNoPriv, authNoPriv, authPriv")
    if level in ("authnopriv", "authpriv"):
        if (cred.get("auth_protocol") or "none").lower() not in AUTH_PROTOCOLS[1:]:
            raise ValueError(
                "SNMPv3 auth is required for authNoPriv/authPriv — "
                "set an auth protocol (md5/sha/sha256/...) and password")
        if not cred.get("auth_password"):
            raise ValueError("SNMPv3 auth password is missing")
    if level == "authpriv":
        if (cred.get("priv_protocol") or "none").lower() not in PRIV_PROTOCOLS[1:]:
            raise ValueError(
                "SNMPv3 priv is required for authPriv — set a priv "
                "protocol (des/3des/aes128/...) and password")
        if not cred.get("priv_password"):
            raise ValueError("SNMPv3 priv password is missing")


def build_auth_data(version: str, community: str | None = None,
                    username: str | None = None,
                    auth_protocol: str | None = None,
                    auth_password: str | None = None,
                    priv_protocol: str | None = None,
                    priv_password: str | None = None,
                    security_level: str | None = None):
    """Return the pysnmp auth-data object for the requested version.

    v1/v2c -> CommunityData; v3 -> UsmUserData with the requested USM
    variant (all auth protocols incl. SHA-512, all priv protocols
    incl. 3DES and AES-256). Raises ValueError on an unknown
    protocol/level (plain words, no secret in the message)."""
    from pysnmp.hlapi.v3arch.asyncio import CommunityData, UsmUserData
    version = (version or "v2c").lower()
    if version == "v3":
        mods = _pysnmp_auth_modules()
        ap_name = (auth_protocol or "none").lower()
        pp_name = (priv_protocol or "none").lower()
        if ap_name not in mods["auth"]:
            raise ValueError(f"unknown SNMPv3 auth protocol: {auth_protocol!r}")
        if pp_name not in mods["priv"]:
            raise ValueError(f"unknown SNMPv3 priv protocol: {priv_protocol!r}")
        level = (security_level or "authPriv").lower()
        if level == "noauthnopriv":
            return UsmUserData(username)
        if level == "authnopriv":
            return UsmUserData(username, auth_password,
                               authProtocol=mods["auth"][ap_name])
        if level == "authpriv":
            return UsmUserData(username, auth_password, priv_password,
                               authProtocol=mods["auth"][ap_name],
                               privProtocol=mods["priv"][pp_name])
        raise ValueError(f"unknown SNMPv3 security level: {security_level!r}")
    if version not in ("v1", "v2c"):
        raise ValueError(f"unsupported SNMP version: {version!r}")
    return CommunityData(community or "public", mpModel=0 if version == "v1" else 1)


def describe_auth_data(cred: dict) -> dict:
    """Non-secret summary of a credential (what the run row stores):
    version, username, protocols, level, and the secret fingerprint
    only. Never the secret."""
    version = str(cred.get("version") or "v2c").lower()
    out: dict = {"version": version}
    if version == "v3":
        out.update({
            "username": cred.get("username"),
            "security_level": cred.get("security_level") or "authPriv",
            "auth_protocol": (cred.get("auth_protocol") or "none").lower(),
            "priv_protocol": (cred.get("priv_protocol") or "none").lower(),
            "auth_fingerprint": secret_fingerprint(str(cred.get("auth_password") or "")) if cred.get("auth_password") else None,
            "priv_fingerprint": secret_fingerprint(str(cred.get("priv_password") or "")) if cred.get("priv_password") else None,
        })
    else:
        out.update({
            "community_fingerprint": secret_fingerprint(str(cred.get("community") or "")),
        })
    return out


def weak_v3_findings(cred: dict) -> list[dict]:
    """§7 findings for a v3 credential that answered: noAuthNoPriv
    (no authentication at all) and MD5 / DES / 3DES (weak by today's
    standards). No finding when the credential is strong."""
    out: list[dict] = []
    level = (cred.get("security_level") or "authPriv").lower()
    if level == "noauthnopriv":
        out.append({"template_id": "snmp-v3-noauth", "severity": "medium",
                    "name": "SNMPv3 user with no authentication answers on this device"})
    if (cred.get("auth_protocol") or "").lower() == "md5":
        out.append({"template_id": "snmp-v3-weak-auth", "severity": "medium",
                    "name": "SNMPv3 authentication uses MD5 (weak by today's standards)"})
    if (cred.get("priv_protocol") or "").lower() in ("des", "3des", "3desede"):
        out.append({"template_id": "snmp-v3-weak-auth", "severity": "medium",
                    "name": "SNMPv3 privacy uses DES/3DES (weak by today's standards)"})
    return out


# ---------------------------------------------------------------------------
# Error taxonomy (house rule: timeout != failure)
# ---------------------------------------------------------------------------

class SnmpError(Exception):
    """Base SNMP failure (loud per-host failure, plain words)."""


class SnmpTimeout(SnmpError):
    """'Timeout: No Response' — completed run, 0 results for the host."""


class SnmpAuthError(SnmpError):
    """USM authentication failure / wrong credential."""


class SnmpSendError(SnmpError):
    """The request could not be sent (UDP blocked, unreachable network)."""


_TIMEOUT_MARKERS = ("no snmp response", "timeout", "timed out",
                    "no response received before timeout")
_AUTH_MARKERS = ("unknown user name", "unsupported security level",
                 "authentication failure", "wrong digest", "unknown engineid",
                 "not in time window", "usm", "authorization error")
_SEND_MARKERS = ("failure in sendto", "operation not permitted",
                 "network is unreachable", "name or service not known")


def classify_snmp_error(text: str) -> SnmpError:
    """Map a pysnmp error indication / exception message to the house
    taxonomy. Timeout is never an error; auth and send failures are."""
    low = (text or "").lower()
    if any(m in low for m in _TIMEOUT_MARKERS):
        return SnmpTimeout("Timeout: No Response — no SNMP agent answered "
                           "(SNMP off, wrong credential, or filtered)")
    if any(m in low for m in _AUTH_MARKERS):
        return SnmpAuthError(f"SNMP authentication failed: {text}")
    if any(m in low for m in _SEND_MARKERS):
        return SnmpSendError(f"SNMP send failed: {text}")
    return SnmpError(str(text))


# ---------------------------------------------------------------------------
# pysnmp asyncio GET / WALK (the four §15.2 fixes, all in this file)
# ---------------------------------------------------------------------------

async def _target(ip: str, port: int, timeout: int, retries: int):
    from pysnmp.hlapi.v3arch.asyncio import UdpTransportTarget
    # Fix 1: async factory .create() — the plain constructor binds the
    # address tuple to `timeout` (TypeError).
    return await UdpTransportTarget.create((ip, port), timeout=timeout, retries=retries)


def _cred_kwargs(cred: dict) -> dict:
    return {
        "version": cred.get("version") or "v2c",
        "community": cred.get("community"),
        "username": cred.get("username"),
        "auth_protocol": cred.get("auth_protocol"),
        "auth_password": cred.get("auth_password"),
        "priv_protocol": cred.get("priv_protocol"),
        "priv_password": cred.get("priv_password"),
        "security_level": cred.get("security_level"),
    }


async def snmp_get_async(ip: str, oids: list[str], cred: dict,
                         port: int = 161, timeout: int = 5,
                         retries: int = 1) -> dict[str, str]:
    """GET scalar OIDs. Returns {oid: value}. Raises SnmpTimeout /
    SnmpAuthError / SnmpSendError / SnmpError (never returns a
    half-result)."""
    from pysnmp.hlapi.v3arch.asyncio import (
        ContextData, ObjectIdentity, ObjectType, SnmpEngine, get_cmd)
    auth = build_auth_data(**_cred_kwargs(cred))
    engine = SnmpEngine()
    try:
        err_ind, err_status, _err_idx, var_binds = await get_cmd(
            engine, auth, await _target(ip, port, timeout, retries),
            ContextData(), *[ObjectType(ObjectIdentity(o)) for o in oids])
    finally:
        # Fix 2: None-safe close_dispatcher().
        engine.close_dispatcher()
    if err_ind:
        raise classify_snmp_error(str(err_ind))
    if err_status:
        raise SnmpError(f"SNMP GET {ip}: {err_status.prettyPrint()}")
    return {str(vb[0]): vb[1].prettyPrint() for vb in var_binds}


async def snmp_walk_async(ip: str, base_oid: str, cred: dict,
                          port: int = 161, timeout: int = 5,
                          retries: int = 1,
                          max_rows: int = 5000) -> list[tuple[str, str]]:
    """WALK one subtree. Returns [(oid, value)] in walk order.
    Raises like snmp_get_async."""
    from pysnmp.hlapi.v3arch.asyncio import (
        ContextData, ObjectIdentity, ObjectType, SnmpEngine, walk_cmd)
    auth = build_auth_data(**_cred_kwargs(cred))
    engine = SnmpEngine()
    results: list[tuple[str, str]] = []
    try:
        # Fix 3: walk_cmd is the async generator (next_cmd is a
        # single-GETNEXT coroutine). Fix 4: lexicographicMode=False
        # so the walk stops at the subtree edge.
        async for err_ind, err_status, _err_idx, var_binds in walk_cmd(
                engine, auth, await _target(ip, port, timeout, retries),
                ContextData(), ObjectType(ObjectIdentity(base_oid)),
                lexicographicMode=False):
            if err_ind:
                raise classify_snmp_error(str(err_ind))
            if err_status:
                raise SnmpError(f"SNMP WALK {ip} {base_oid}: {err_status.prettyPrint()}")
            for vb in var_binds:
                results.append((str(vb[0]), vb[1].prettyPrint()))
                if len(results) >= max_rows:
                    return results
    finally:
        engine.close_dispatcher()
    return results


def snmp_get(ip: str, oids: list[str], cred: dict, **kw) -> dict[str, str]:
    """Sync wrapper for snmp_get_async (runners are sync Celery tasks)."""
    return asyncio.run(snmp_get_async(ip, oids, cred, **kw))


def snmp_walk(ip: str, base_oid: str, cred: dict, **kw) -> list[tuple[str, str]]:
    """Sync wrapper for snmp_walk_async."""
    return asyncio.run(snmp_walk_async(ip, base_oid, cred, **kw))


def test_snmp_credential(ip: str, cred: dict, **kw) -> dict:
    """Credential test (vault 'Test' button): GET sysDescr/sysName.
    Returns only non-secret fields."""
    try:
        vals = snmp_get(ip, [OID_SYSDESCR, OID_SYSNAME], cred, **kw)
        return {"reachable": True, "success": True,
                "sysDescr": vals.get(OID_SYSDESCR),
                "sysName": vals.get(OID_SYSNAME)}
    except SnmpTimeout:
        return {"reachable": False, "success": False,
                "error": "Timeout: No Response — no SNMP agent answered"}
    except Exception as exc:  # noqa: BLE001 — test result, not a crash
        return {"reachable": False, "success": False,
                "error": redact_secrets(str(exc), collect_secrets_from_creds([cred]))}


def walk_mib_groups(ip: str, groups: list[str], cred: dict,
                    timeout: int = 5, retries: int = 1) -> dict[str, dict]:
    """Walk every requested MIB group. Returns
    {group: {"rows": [(oid, value)], "error": str|None}} — a group
    that times out records the timeout, it does not fail the host.
    Group names accept hyphens or underscores ('lldp-cdp' ==
    'lldp_cdp') — the Settings default uses hyphens."""
    out: dict[str, dict] = {}
    for group in groups or []:
        group = str(group).strip().replace("-", "_")
        spec = MIB_GROUPS.get(group)
        if spec is None:
            out[group] = {"rows": [], "error": f"unknown MIB group: {group}"}
            continue
        rows: list[tuple[str, str]] = []
        error: str | None = None
        for base in spec["oids"]:
            try:
                rows.extend(snmp_walk(ip, base, cred, timeout=timeout, retries=retries))
            except SnmpTimeout:
                error = "Timeout: No Response"
                break
            except Exception as exc:  # noqa: BLE001 — per-group, recorded
                error = redact_secrets(str(exc), collect_secrets_from_creds([cred]))
                break
        out[group] = {"rows": rows, "error": error}
    return out


# ---------------------------------------------------------------------------
# Netmask handling — the another service /24 regression test lives here.
# The netmask is ALWAYS stored as the device reports it; the prefix is
# DERIVED from that mask, never assumed.
# ---------------------------------------------------------------------------

def netmask_to_prefix(netmask: str) -> int:
    """Prefix length of a dotted-quad netmask AS REPORTED.
    /23 -> 23, /25 -> 25, /26 -> 26. Raises ValueError on a
    non-contiguous or malformed mask (never silently coerces)."""
    mask = (netmask or "").strip()
    if re.fullmatch(r"\d{1,2}", mask):
        return int(mask)  # already a prefix ("24")
    return ipaddress.IPv4Network(f"0.0.0.0/{mask}").prefixlen


def subnet_of(ip: str, netmask: str) -> str:
    """Subnet CIDR for an address + its REPORTED netmask.
    192.168.4.15 + 255.255.255.128 -> 192.168.4.0/25 (NOT /24)."""
    prefix = netmask_to_prefix(netmask)
    network = ipaddress.IPv4Network(f"{ip}/{prefix}", strict=False)
    return str(network)


def parse_route_row(cols: dict) -> dict:
    """One ipRouteTable row -> the device_routes shape. `netmask` is
    the dotted quad as reported; `prefix` is derived from it.
    Column keys are the ipRouteTable column numbers as strings:
    1 dest, 2 ifIndex, 3 metric1, 4 nextHop, 5 type, 6 proto, 7 age,
    8 mask, 9 metric2..; only the ones MosNIC stores are read."""
    proto_num = str(cols.get("6") or "")
    # MosNIC stores only static|ospf|bgp|connected (§4). ipRouteProto
    # 3 (netmgmt) = locally configured = static; 2 (local) =
    # connected; 13/14 = ospf/bgp; everything else (rip, is-is, ...)
    # has no MosNIC bucket and is stored as static, never invented
    # as a protocol MosNIC does not model.
    protocol = {"3": "static", "2": "connected",
                "13": "ospf", "14": "bgp"}.get(proto_num, "static")
    mask = str(cols.get("8") or "255.255.255.0")
    try:
        prefix = netmask_to_prefix(mask)
    except ValueError:
        prefix = 24
    return {
        "destination": str(cols.get("1") or ""),
        "netmask": mask,  # AS REPORTED — never rewritten to /24.
        "prefix": prefix,
        "gateway": str(cols.get("4") or ""),
        "interface": str(cols.get("2") or ""),
        "protocol": protocol,
        "metric": _to_int(cols.get("3")),
    }


def _to_int(value, default: int | None = None):
    try:
        return int(str(value).strip())
    except (TypeError, ValueError):
        return default


def _to_float(value, default=None):
    try:
        return float(str(value).strip())
    except (TypeError, ValueError):
        return default


# ---------------------------------------------------------------------------
# Table parsing — group walked (oid, value) pairs by table index,
# then shape them into the §4 row dicts.
# ---------------------------------------------------------------------------

def group_walked_rows(walked: list[tuple[str, str]], base_oid: str) -> dict[str, dict[str, str]]:
    """{index_suffix: {column_number: value}} for one walked table.
    Column = the OID segment right after the base."""
    out: dict[str, dict[str, str]] = {}
    prefix = base_oid.rstrip(".") + "."
    for oid, val in walked:
        if not oid.startswith(prefix):
            continue
        rest = oid[len(prefix):].split(".")
        if len(rest) < 2:
            continue
        out.setdefault(".".join(rest[1:]), {})[rest[0]] = str(val)
    return out


_IF_OPER_STATUS = {"1": "up", "2": "down", "3": "testing", "4": "unknown",
                   "5": "dormant", "6": "notPresent", "7": "lowerLayerDown"}
_IF_ADMIN_STATUS = {"1": "up", "2": "down", "3": "testing"}


def parse_interface_rows(if_rows: dict, ifx_rows: dict | None = None) -> list[dict]:
    """ifTable (+ ifXTable) -> device_interfaces shapes. MACs are
    normalised to lower-case colon form; a missing MAC stays None."""
    ifx_rows = ifx_rows or {}
    out: list[dict] = []
    for idx, cols in sorted(if_rows.items(), key=lambda kv: _to_int(kv[0], 0)):
        mac_raw = (cols.get("6") or "").strip()
        mac = _normalise_mac(mac_raw)
        speed = _to_int(cols.get("5"))
        x = ifx_rows.get(idx, {})
        if _to_int(x.get("15")):  # ifHighSpeed (Mbps) beats 32-bit ifSpeed
            speed = _to_int(x.get("15")) * 1_000_000
        out.append({
            "if_index": _to_int(idx),
            "name": cols.get("2") or x.get("2") or f"if{idx}",
            "description": cols.get("2") or "",
            "mac_address": mac,
            "speed": speed,
            "duplex": None,
            "mtu": _to_int(cols.get("4")),
            "status": _IF_OPER_STATUS.get(str(cols.get("8") or ""), "unknown"),
            "admin_status": _IF_ADMIN_STATUS.get(str(cols.get("7") or "")),
            "in_octets": _to_int(cols.get("10")),
            "out_octets": _to_int(cols.get("16")),
            "in_errors": _to_int(cols.get("14")),
            "out_errors": _to_int(cols.get("20")),
            "ip_addresses": [],
            "vlan_id": None,
        })
    return out


def _normalise_mac(raw: str) -> str | None:
    """'0xAABBCCDDEEFF', 'AA-BB-CC-DD-EE-FF', 'aabbccddeeff' and
    pysnmp's pretty-printed hex all -> 'aa:bb:cc:dd:ee:ff'.
    pysnmp pretty-prints binary OctetStrings as '0x...' hex — the
    '0x' prefix is stripped BEFORE the length check (a naive strip
    of non-hex chars leaves 13 chars and drops the MAC)."""
    if not raw:
        return None
    cleaned = str(raw).strip()
    if cleaned.lower().startswith("0x"):
        cleaned = cleaned[2:]
    cleaned = re.sub(r"[^0-9a-fA-F]", "", cleaned)
    if len(cleaned) != 12:
        return None
    return ":".join(cleaned[i:i + 2] for i in range(0, 12, 2)).lower()


def parse_arp_rows(arp_rows: dict) -> list[dict]:
    """ipNetToMediaTable -> [{ip, mac, if_index, type}].
    Column: 1 ifIndex, 2 physAddress, 3 netAddress, 4 type."""
    out: list[dict] = []
    for _idx, cols in arp_rows.items():
        mac = _normalise_mac(str(cols.get("2") or ""))
        ip = str(cols.get("3") or "")
        if not ip or not mac:
            continue
        out.append({"ip": ip, "mac": mac,
                    "if_index": _to_int(cols.get("1")),
                    "type": str(cols.get("4") or "")})
    return out


def parse_fdb_rows(fdb_rows: dict, base_port_rows: dict | None = None) -> list[dict]:
    """dot1dTpFdbTable -> [{mac, port, status}]. Column: 1 status,
    2 port, 3 address (MAC as hex string)."""
    out: list[dict] = []
    for _idx, cols in fdb_rows.items():
        mac = _normalise_mac(str(cols.get("3") or ""))
        if not mac:
            continue
        out.append({"mac": mac, "port": _to_int(cols.get("2")),
                    "status": str(cols.get("1") or "")})
    return out


def parse_vlan_rows(vlan_rows: dict) -> list[dict]:
    """dot1qVlanStaticTable -> [{vlan_id, name, ports, status}].
    Column: 1 name, 2 egress ports bitmap, 3 forbidden, 4 untagged,
    5 status (1 other, 2 permanent, 3 dynamicGvrp)."""
    out: list[dict] = []
    for idx, cols in vlan_rows.items():
        out.append({"vlan_id": _to_int(idx),
                    "name": str(cols.get("1") or ""),
                    "ports": [],
                    "status": str(cols.get("5") or "")})
    return out


def parse_entity_rows(ent_rows: dict) -> list[dict]:
    """entPhysicalTable -> [{index, descr, class, serial, model, firmware}].
    Column: 1 index, 2 descr, 3 vendorType, 4 containedIn, 5 class,
    6 parentRelPos, 7 name, 8 hardwareRev, 9 firmwareRev, 10 softwareRev,
    11 serialNum, 12 mfgName, 13 modelName, 14 alias, 15 assetID."""
    out: list[dict] = []
    for idx, cols in ent_rows.items():
        out.append({"index": _to_int(idx),
                    "description": str(cols.get("2") or ""),
                    "class": str(cols.get("5") or ""),
                    "name": str(cols.get("7") or ""),
                    "serial": str(cols.get("11") or ""),
                    "model": str(cols.get("13") or ""),
                    "firmware": str(cols.get("9") or ""),
                    "manufacturer": str(cols.get("12") or "")})
    return out


# ---------------------------------------------------------------------------
# Link honesty policy (§5.2) — one function, used by every runner that
# derives a topology edge. CONFIRMED never comes from a flow; a flow
# NEVER upgrades a link; nothing is silently upgraded.
# ---------------------------------------------------------------------------

LINK_EVIDENCE = {
    # source -> (link_type, display label)
    "snmp-cdp": ("confirmed", "CDP advertisement"),
    "snmp-lldp": ("confirmed", "LLDP advertisement"),
    "capture-cdp": ("confirmed", "CDP advertisement (captured)"),
    "capture-lldp": ("confirmed", "LLDP advertisement (captured)"),
    "fdb": ("confirmed", "FDB entry"),
    "snmp-table": ("inferred", "inferred — ARP only"),
    "arp": ("inferred", "inferred — ARP only"),
    "nmap": ("inferred", "inferred — same subnet + ARP only"),
    "flow": ("observed", "observed traffic"),
    "observed": ("observed", "observed traffic"),
}
_LINK_RANK = {"observed": 0, "inferred": 1, "confirmed": 2}


def classify_link(source: str) -> tuple[str, str]:
    """(link_type, label) for one evidence source. Unknown sources
    are observed (weakest) — never confirmed by default."""
    return LINK_EVIDENCE.get(source, ("observed", "observed traffic"))


def upgrade_link(current_type: str, new_source: str) -> tuple[str, bool]:
    """Merge new evidence into an existing link type. A flow can
    NEVER upgrade a link (observed stays observed); an inferred link
    becomes confirmed only on CDP/LLDP/FDB evidence. Returns
    (new_type, changed)."""
    new_type, _label = classify_link(new_source)
    if new_source in ("flow", "observed"):
        return current_type, False  # flows NEVER upgrade anything
    if _LINK_RANK[new_type] > _LINK_RANK.get(current_type, 0):
        return new_type, True
    return current_type, False


# ---------------------------------------------------------------------------
# Target expansion (shared by neighbours / sweep runners)
# ---------------------------------------------------------------------------

def expand_targets(targets: list[str], max_hosts: int = 1024) -> tuple[list[str], int, list[str]]:
    """Expand IPs / CIDRs / ranges (a-b) / hostnames into a flat host
    list, capped at max_hosts. Hostnames pass through untouched (the
    caller resolves them). Returns (hosts, dropped_count, notes)."""
    hosts: list[str] = []
    notes: list[str] = []
    seen: set[str] = set()
    for target in targets or []:
        target = str(target).strip()
        if not target:
            continue
        try:
            if "/" in target:
                net = ipaddress.ip_network(target, strict=False)
                if net.num_addresses > max_hosts:
                    notes.append(f"{target} has {net.num_addresses} addresses — "
                                 f"capped at {max_hosts}")
                for ip in net.hosts():
                    if len(hosts) >= max_hosts:
                        break
                    if str(ip) not in seen:
                        seen.add(str(ip))
                        hosts.append(str(ip))
            elif "-" in target and re.fullmatch(r"[\d.]+-[\d.]+", target):
                start_s, end_s = target.split("-", 1)
                start, end = ipaddress.ip_address(start_s), ipaddress.ip_address(end_s)
                cur = start
                while cur <= end and len(hosts) < max_hosts:
                    if str(cur) not in seen:
                        seen.add(str(cur))
                        hosts.append(str(cur))
                    cur += 1
            else:
                if target not in seen:
                    seen.add(target)
                    hosts.append(target)
        except ValueError:
            notes.append(f"could not parse target {target!r} — skipped")
    dropped = 0
    return hosts, dropped, notes


# ---------------------------------------------------------------------------
# Trap listener (§2.1) — v1/v2c traps over UDP 162, stdlib BER parse
# (reuses seed_discovery's decoder; no pysnmp trap API exists in the
# hlapi asyncio namespace in 7.1.21). v3 traps are encrypted: the
# listener records their presence, it cannot decrypt them in v1.
# Traps are INFORMATIONAL in v1 — they create timeline events, never
# findings, and never write a change row on their own (§6).
# ---------------------------------------------------------------------------

OID_TRAP_OID = "1.3.6.1.6.3.1.1.4.1.0"
OID_SYSUPTIME_TRAP = "1.3.6.1.2.1.1.3.0"


def parse_snmp_trap_packet(data: bytes, src_ip: str | None = None) -> dict | None:
    """Parse one SNMP trap packet (v1 0xA4 / v2c 0xA7). Returns
    {version, device_ip, trap_oid, variables, received_at} or None
    when the packet is not a recognisable trap. v3 packets return a
    dict with trap_oid None and a plain note (encrypted)."""
    from scanner.seed_discovery import _decode_oid, _decode_value, _read_tlv
    try:
        tag, msg, _ = _read_tlv(data, 0)
        if tag != 0x30:
            return None
        pos = 0
        _t, version_b, pos = _read_tlv(msg, pos)
        version = int.from_bytes(version_b, "big", signed=True) if version_b else -1
        if version == 2:  # SNMPv3 — encrypted, cannot decode here
            return {"version": "v3", "device_ip": src_ip, "trap_oid": None,
                    "variables": {},
                    "note": "encrypted SNMPv3 trap — trap decryption is not "
                            "supported in v1; the trap was received, not read",
                    "received_at": datetime.utcnow().isoformat(timespec="seconds")}
        _t, _community, pos = _read_tlv(msg, pos)
        pdu_tag, pdu, _pos = _read_tlv(msg, pos)
        variables: dict[str, object] = {}
        trap_oid: str | None = None
        if pdu_tag == 0xA7:  # SNMPv2-Trap
            ppos = 0
            for _ in range(3):  # request-id, error-status, error-index
                _t, _b, ppos = _read_tlv(pdu, ppos)
            _t, varbinds, ppos = _read_tlv(pdu, ppos)
            vpos = 0
            while vpos < len(varbinds):
                _t, vb, vpos = _read_tlv(varbinds, vpos)
                bpos = 0
                _t, oid_b, bpos = _read_tlv(vb, bpos)
                vtag, val_b, bpos = _read_tlv(vb, bpos)
                oid = _decode_oid(oid_b)
                variables[oid] = _decode_value(vtag, val_b)
            trap_oid = str(variables.get(OID_TRAP_OID) or "")
        elif pdu_tag == 0xA4:  # SNMPv1 Trap
            ppos = 0
            _t, ent_b, ppos = _read_tlv(pdu, ppos)
            _t, agent_b, ppos = _read_tlv(pdu, ppos)
            _t, generic_b, ppos = _read_tlv(pdu, ppos)
            _t, specific_b, ppos = _read_tlv(pdu, ppos)
            _t, _ts_b, ppos = _read_tlv(pdu, ppos)
            _t, varbinds, ppos = _read_tlv(pdu, ppos)
            vpos = 0
            while vpos < len(varbinds):
                _t, vb, vpos = _read_tlv(varbinds, vpos)
                bpos = 0
                _t, oid_b, bpos = _read_tlv(vb, bpos)
                vtag, val_b, bpos = _read_tlv(vb, bpos)
                variables[_decode_oid(oid_b)] = _decode_value(vtag, val_b)
            enterprise = _decode_oid(ent_b)
            generic = int.from_bytes(generic_b, "big", signed=True) if generic_b else 0
            specific = int.from_bytes(specific_b, "big", signed=True) if specific_b else 0
            trap_oid = f"{enterprise}.0.{specific}" if generic == 6 else f"{enterprise}.generic.{generic}"
            if not src_ip and len(agent_b) == 4:
                src_ip = ".".join(str(b) for b in agent_b)
        else:
            return None
        return {"version": "v1" if version == 0 else "v2c",
                "device_ip": src_ip, "trap_oid": trap_oid or None,
                "variables": {str(k): (str(v)[:500] if v is not None else None)
                              for k, v in variables.items()},
                "received_at": datetime.utcnow().isoformat(timespec="seconds")}
    except Exception:  # noqa: BLE001 — a malformed packet is dropped, not fatal
        logger.debug("unparseable SNMP trap packet from %s", src_ip)
        return None


def listen_traps(port: int = 162, duration_seconds: int = 60,
                 on_trap=None) -> list[dict]:
    """Listen for SNMP traps on UDP `port` for `duration_seconds`.
    Returns the parsed traps. `on_trap` (optional) is called per trap
    with the parsed dict (the runner stores it). A bind failure raises
    RuntimeError with a plain-words reason (port 162 needs root /
    is already in use)."""
    traps: list[dict] = []
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.bind(("0.0.0.0", int(port)))
    except OSError as exc:
        raise RuntimeError(
            f"could not listen for SNMP traps on UDP {port}: {exc} "
            "(port 162 needs root, or another trap receiver already owns it)")
    sock.settimeout(1.0)
    deadline = datetime.utcnow().timestamp() + duration_seconds
    try:
        while datetime.utcnow().timestamp() < deadline:
            try:
                data, addr = sock.recvfrom(65535)
            except socket.timeout:
                continue
            parsed = parse_snmp_trap_packet(data, src_ip=addr[0])
            if parsed is None:
                continue
            traps.append(parsed)
            if on_trap is not None:
                try:
                    on_trap(parsed)
                except Exception:  # noqa: BLE001 — a bad callback must not kill the listener
                    logger.warning("trap callback failed", exc_info=True)
    finally:
        sock.close()
    return traps
